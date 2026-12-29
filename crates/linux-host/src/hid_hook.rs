// Copyright (c) budicuy by dolphin developer 2026
//! Seam `#![no_std]` `HidDeviceHook` untuk routing `CreateFile`/`ReadFile`/`WriteFile`/`OVERLAPPED` perangkat HID.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::sync_primitives::FutexLock;
use crate::syscall::{sys_futex_wait, sys_futex_wake};
use crate::win64_api::{
    OverlappedLayout, complete_overlapped_io, complete_overlapped_io_error, set_current_last_error,
};

/// Batas bawah rentang handle perangkat HID sintetis.
pub const HID_HANDLE_BASE: u64 = 0x5400_0000_0000_0001;
/// Batas atas rentang handle perangkat HID sintetis.
pub const HID_HANDLE_END: u64 = 0x5400_0000_0000_FFFF;

const STATUS_PENDING: u64 = 0x0000_0103;
const STATUS_CANCELLED: u64 = 0xC000_0120;
const STATUS_UNSUCCESSFUL: u64 = 0xC000_0001;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_NO_SYSTEM_RESOURCES: u32 = 1450;
const MAX_PENDING_HID_READS: usize = 64;

/// HidReadOutcome - Hasil satu operasi baca laporan HID dari backend host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidReadOutcome {
    /// Data laporan tersedia dan telah ditulis sebanyak `usize` byte.
    Ready(usize),
    /// Belum ada perubahan baru (untuk `FILE_FLAG_OVERLAPPED` atau poll non-blocking).
    Pending,
    /// Perangkat fisik dicabut (`ENODEV`/`EIO`) atau handle telah ditutup.
    Disconnected,
    /// Kegagalan lain dengan kode error Win32.
    Error(u32),
}

/// HidDeviceHook - Kontrak host untuk melayani operasi file & `OVERLAPPED` perangkat HID.
pub trait HidDeviceHook: Send + Sync {
    /// open_device - Membuka handle perangkat HID berdasarkan path `\\?\hid#...`.
    fn open_device(&self, path_utf8: &[u8], overlapped: bool) -> Option<u64>;
    /// read_report - Membaca laporan HID kanonik (sinkron menunggu via `poll`, asinkron `Pending`).
    fn read_report(&self, handle: u64, dst: &mut [u8], overlapped: bool) -> HidReadOutcome;
    /// poll_overlapped - Memeriksa atau menunggu penyelesaian pembacaan `OVERLAPPED`.
    fn poll_overlapped(&self, handle: u64, wait: bool, dst: &mut [u8]) -> HidReadOutcome;
    /// write_report - Mengirim laporan output (mis. rumble) ke perangkat fisik.
    fn write_report(&self, handle: u64, src: &[u8]) -> Option<usize>;
    /// cancel_io - Membatalkan operasi I/O yang sedang menunggu pada `handle`.
    fn cancel_io(&self, handle: u64) -> bool;
    /// close_device - Menutup handle perangkat HID dan melepaskan sumber daya.
    fn close_device(&self, handle: u64) -> bool;
    /// query_device_path - Mengembalikan path Windows lengkap perangkat HID.
    fn query_device_path(&self, handle: u64, out: &mut [u8; 128]) -> Option<usize>;
    /// query_slot - Mengembalikan indeks slot kanonik `EvdevHub` (`0..8`) untuk `handle`.
    fn query_slot(&self, handle: u64) -> Option<usize>;
}

#[derive(Clone, Copy)]
struct PendingHidRead {
    active: bool,
    in_flight: bool,
    cancelled: bool,
    handle: u64,
    ov_addr: usize,
    buf_addr: usize,
    buf_len: usize,
}

impl PendingHidRead {
    const fn empty() -> Self {
        Self {
            active: false,
            in_flight: false,
            cancelled: false,
            handle: 0,
            ov_addr: 0,
            buf_addr: 0,
            buf_len: 0,
        }
    }
}

static ACTIVE_HID_HOOK: FutexLock<Option<&'static dyn HidDeviceHook>> = FutexLock::new(None);
static PENDING_HID_READS: FutexLock<[PendingHidRead; MAX_PENDING_HID_READS]> =
    FutexLock::new([PendingHidRead::empty(); MAX_PENDING_HID_READS]);
static PENDING_DRAIN_SEQ: AtomicU32 = AtomicU32::new(0);

/// is_hid_handle - Mengembalikan `true` jika `handle` berada dalam rentang handle perangkat HID.
pub const fn is_hid_handle(handle: u64) -> bool {
    handle >= HID_HANDLE_BASE && handle <= HID_HANDLE_END
}

/// is_hid_device_path_bytes - Mengecek prefix `\\?\hid#` secara case-insensitive.
pub fn is_hid_device_path_bytes(path_utf8: &[u8]) -> bool {
    const PREFIX: &[u8; 8] = br"\\?\hid#";
    if path_utf8.len() < PREFIX.len() {
        return false;
    }
    for (i, &expected) in PREFIX.iter().enumerate() {
        if path_utf8[i].to_ascii_lowercase() != expected {
            return false;
        }
    }
    true
}

/// set_active_hid_hook - Memasang atau melepas backend `HidDeviceHook` aktif.
pub fn set_active_hid_hook(hook: Option<&'static dyn HidDeviceHook>) {
    let mut guard = ACTIVE_HID_HOOK.lock();
    *guard = hook;
}

/// active_hid_hook - Mengambil backend `HidDeviceHook` aktif bila terpasang.
pub fn active_hid_hook() -> Option<&'static dyn HidDeviceHook> {
    let guard = ACTIVE_HID_HOOK.lock();
    *guard
}

/// open_hid_if_matching - Mengintersep `CreateFile{A,W}` bila path berawalan `\\?\hid#`.
pub fn open_hid_if_matching(path_utf8: &[u8], overlapped: bool) -> Option<u64> {
    if !is_hid_device_path_bytes(path_utf8) {
        return None;
    }
    let hook = active_hid_hook()?;
    hook.open_device(path_utf8, overlapped)
}

fn notify_pending_drain() {
    PENDING_DRAIN_SEQ.fetch_add(1, Ordering::Release);
    let _ = sys_futex_wake(&PENDING_DRAIN_SEQ, i32::MAX);
}

fn record_pending_read(handle: u64, ov_addr: usize, buf_addr: usize, buf_len: usize) -> bool {
    let mut table = PENDING_HID_READS.lock();
    for slot in table.iter_mut() {
        if slot.active && slot.handle == handle && slot.ov_addr == ov_addr {
            if slot.in_flight {
                return false;
            }
            slot.cancelled = false;
            slot.buf_addr = buf_addr;
            slot.buf_len = buf_len;
            return true;
        }
    }
    for slot in table.iter_mut() {
        if !slot.active && !slot.in_flight {
            *slot = PendingHidRead {
                active: true,
                in_flight: false,
                cancelled: false,
                handle,
                ov_addr,
                buf_addr,
                buf_len,
            };
            return true;
        }
    }
    false
}

#[cfg(test)]
static LAST_HID_ERROR_TEST: AtomicU32 = AtomicU32::new(0);

fn set_hid_error(code: u32) {
    #[cfg(test)]
    LAST_HID_ERROR_TEST.store(code, Ordering::Release);
    set_current_last_error(code);
}

/// handle_hid_read_file - Melayani `ReadFile` untuk handle perangkat HID (sinkron & `OVERLAPPED`).
///
/// # Safety
/// - Bila `buffer` non-null, pemanggil wajib menjamin writable minimal `bytes_to_read` byte.
/// - Bila `bytes_read` non-null, wajib writable 4 byte.
/// - Bila `overlapped` non-null, wajib writable 32 byte dan tetap hidup hingga I/O selesai/dibatalkan.
pub unsafe fn handle_hid_read_file(
    handle: u64,
    buffer: *mut u8,
    bytes_to_read: u32,
    bytes_read: *mut u32,
    overlapped: *mut OverlappedLayout,
) -> i32 {
    let Some(hook) = active_hid_hook() else {
        set_hid_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let len = usize::try_from(bytes_to_read).unwrap_or(0);
    let dst = if len == 0 || buffer.is_null() {
        &mut []
    } else {
        // SAFETY: Pemanggil Win64 menjamin `buffer` writable sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts_mut(buffer, len) }
    };
    let is_ov = !overlapped.is_null();
    match hook.read_report(handle, dst, is_ov) {
        HidReadOutcome::Ready(n) => {
            let count = u32::try_from(n).unwrap_or(u32::MAX);
            if !bytes_read.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `bytes_read` writable 4 byte bila non-null.
                unsafe { bytes_read.write_unaligned(count) };
            }
            if is_ov {
                complete_overlapped_io(handle, overlapped, count);
            }
            set_hid_error(0);
            1
        }
        HidReadOutcome::Pending => {
            if is_ov {
                if !record_pending_read(handle, overlapped.addr(), buffer.addr(), len) {
                    complete_overlapped_io_error(handle, overlapped, STATUS_UNSUCCESSFUL);
                    set_hid_error(ERROR_NO_SYSTEM_RESOURCES);
                    return 0;
                }
                // SAFETY: `overlapped` non-null 32 byte valid sesuai kontrak `ReadFile`.
                unsafe {
                    (*overlapped).internal = STATUS_PENDING;
                    (*overlapped).internal_high = 0;
                }
            }
            set_hid_error(ERROR_IO_PENDING);
            0
        }
        HidReadOutcome::Disconnected => {
            if is_ov {
                complete_overlapped_io_error(handle, overlapped, STATUS_UNSUCCESSFUL);
            }
            set_hid_error(ERROR_DEVICE_NOT_CONNECTED);
            0
        }
        HidReadOutcome::Error(err) => {
            if is_ov {
                complete_overlapped_io_error(handle, overlapped, STATUS_UNSUCCESSFUL);
            }
            set_hid_error(err);
            0
        }
    }
}

/// handle_hid_write_file - Melayani `WriteFile` (laporan rumble/output) untuk handle perangkat HID.
///
/// # Safety
/// - Bila `buffer` non-null, pemanggil wajib menjamin readable minimal `bytes_to_write` byte.
/// - Bila `bytes_written` non-null, wajib writable 4 byte.
/// - Bila `overlapped` non-null, wajib writable 32 byte.
pub unsafe fn handle_hid_write_file(
    handle: u64,
    buffer: *const u8,
    bytes_to_write: u32,
    bytes_written: *mut u32,
    overlapped: *mut OverlappedLayout,
) -> i32 {
    let Some(hook) = active_hid_hook() else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let len = usize::try_from(bytes_to_write).unwrap_or(0);
    let src = if len == 0 || buffer.is_null() {
        &[]
    } else {
        // SAFETY: Pemanggil Win64 menjamin `buffer` readable sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts(buffer, len) }
    };
    match hook.write_report(handle, src) {
        Some(n) => {
            let count = u32::try_from(n).unwrap_or(u32::MAX);
            if !bytes_written.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `bytes_written` writable 4 byte bila non-null.
                unsafe { bytes_written.write_unaligned(count) };
            }
            if !overlapped.is_null() {
                complete_overlapped_io(handle, overlapped, count);
            }
            set_current_last_error(0);
            1
        }
        None => {
            set_current_last_error(ERROR_DEVICE_NOT_CONNECTED);
            0
        }
    }
}

/// poll_hid_overlapped - Memeriksa/menunggu penyelesaian pembacaan HID `OVERLAPPED` tertunda.
///
/// Mengembalikan `None` bila `handle` bukan handle HID, `Some(true)` bila selesai, `Some(false)` bila masih `Pending`.
///
/// # Safety
/// - Bila `lp_overlapped` non-null, wajib menunjuk `OverlappedLayout` 32 byte valid yang dimiliki pemanggil.
pub unsafe fn poll_hid_overlapped(
    handle: u64,
    lp_overlapped: *const OverlappedLayout,
    wait: bool,
) -> Option<bool> {
    if !is_hid_handle(handle) || lp_overlapped.is_null() {
        return None;
    }
    let ov_addr = lp_overlapped.addr();
    let entry = loop {
        let seq = PENDING_DRAIN_SEQ.load(Ordering::Acquire);
        let mut table = PENDING_HID_READS.lock();
        let Some(slot) = table
            .iter_mut()
            .find(|e| e.active && e.handle == handle && e.ov_addr == ov_addr)
        else {
            return None;
        };
        if slot.in_flight {
            drop(table);
            if !wait {
                return Some(false);
            }
            let _ = sys_futex_wait(&PENDING_DRAIN_SEQ, seq, Some(5_000_000));
            continue;
        }
        slot.in_flight = true;
        break *slot;
    };
    let ov_mut = lp_overlapped.cast_mut();
    if entry.cancelled {
        let mut table = PENDING_HID_READS.lock();
        for slot in table.iter_mut() {
            if slot.handle == handle && slot.ov_addr == ov_addr && slot.in_flight {
                *slot = PendingHidRead::empty();
                break;
            }
        }
        drop(table);
        complete_overlapped_io_error(handle, ov_mut, STATUS_CANCELLED);
        notify_pending_drain();
        return Some(true);
    }
    let Some(hook) = active_hid_hook() else {
        let mut table = PENDING_HID_READS.lock();
        for slot in table.iter_mut() {
            if slot.handle == handle && slot.ov_addr == ov_addr && slot.in_flight {
                *slot = PendingHidRead::empty();
                break;
            }
        }
        drop(table);
        complete_overlapped_io_error(handle, ov_mut, STATUS_UNSUCCESSFUL);
        notify_pending_drain();
        return Some(true);
    };
    let dst = if entry.buf_len == 0 || entry.buf_addr == 0 {
        &mut []
    } else {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(entry.buf_addr);
        // SAFETY: Flag `in_flight` menjamin kepemilikan eksklusif atas buffer & `cancel`/`close` menunggu hingga selesai.
        unsafe { core::slice::from_raw_parts_mut(ptr, entry.buf_len) }
    };
    let outcome = hook.poll_overlapped(handle, wait, dst);
    let mut table = PENDING_HID_READS.lock();
    let mut was_cancelled = false;
    let mut completed = false;
    for slot in table.iter_mut() {
        if slot.handle == handle && slot.ov_addr == ov_addr && slot.in_flight {
            was_cancelled = slot.cancelled;
            if was_cancelled || !matches!(outcome, HidReadOutcome::Pending) {
                *slot = PendingHidRead::empty();
                completed = true;
            } else {
                slot.in_flight = false;
            }
            break;
        }
    }
    drop(table);
    if was_cancelled {
        complete_overlapped_io_error(handle, ov_mut, STATUS_CANCELLED);
        notify_pending_drain();
        return Some(true);
    }
    match outcome {
        HidReadOutcome::Pending => {
            notify_pending_drain();
            Some(false)
        }
        HidReadOutcome::Ready(n) => {
            if completed {
                let count = u32::try_from(n).unwrap_or(u32::MAX);
                complete_overlapped_io(handle, ov_mut, count);
            }
            notify_pending_drain();
            Some(true)
        }
        HidReadOutcome::Disconnected | HidReadOutcome::Error(_) => {
            if completed {
                complete_overlapped_io_error(handle, ov_mut, STATUS_UNSUCCESSFUL);
            }
            notify_pending_drain();
            Some(true)
        }
    }
}

/// cancel_hid_overlapped - Membatalkan operasi baca HID `OVERLAPPED` tertunda pada `handle`.
///
/// # Safety
/// - Bila `lp_overlapped` non-null, hanya dipakai sebagai kunci alamat (tidak di-dereference langsung).
/// - Setiap `OVERLAPPED` yang tercatat pada `handle` wajib tetap valid hingga fungsi ini selesai menunggu `in_flight`.
pub unsafe fn cancel_hid_overlapped(
    handle: u64,
    lp_overlapped: *const OverlappedLayout,
) -> Option<usize> {
    if !is_hid_handle(handle) {
        return None;
    }
    let filter_addr = if lp_overlapped.is_null() {
        None
    } else {
        Some(lp_overlapped.addr())
    };
    let mut cancelled_addrs = [0usize; MAX_PENDING_HID_READS];
    let mut cancelled_count = 0usize;
    let mut waited_in_flight = false;
    {
        let mut table = PENDING_HID_READS.lock();
        for slot in table.iter_mut() {
            if slot.active
                && slot.handle == handle
                && filter_addr.is_none_or(|a| a == slot.ov_addr)
            {
                if slot.in_flight {
                    slot.cancelled = true;
                    waited_in_flight = true;
                } else {
                    let addr = slot.ov_addr;
                    *slot = PendingHidRead::empty();
                    if cancelled_count < MAX_PENDING_HID_READS {
                        cancelled_addrs[cancelled_count] = addr;
                        cancelled_count += 1;
                    }
                }
            }
        }
    }
    for &addr in &cancelled_addrs[..cancelled_count] {
        let ov_ptr = core::ptr::with_exposed_provenance_mut::<OverlappedLayout>(addr);
        complete_overlapped_io_error(handle, ov_ptr, STATUS_CANCELLED);
    }
    if let Some(hook) = active_hid_hook() {
        let _ = hook.cancel_io(handle);
    }
    if waited_in_flight {
        loop {
            let seq = PENDING_DRAIN_SEQ.load(Ordering::Acquire);
            let still_busy = {
                let table = PENDING_HID_READS.lock();
                table.iter().any(|s| {
                    s.in_flight
                        && s.handle == handle
                        && filter_addr.is_none_or(|a| a == s.ov_addr)
                })
            };
            if !still_busy {
                break;
            }
            let _ = sys_futex_wait(&PENDING_DRAIN_SEQ, seq, Some(5_000_000));
        }
    }
    set_current_last_error(if cancelled_count > 0 || waited_in_flight {
        0
    } else {
        ERROR_OPERATION_ABORTED
    });
    Some(cancelled_count + usize::from(waited_in_flight))
}

/// close_hid_handle - Membatalkan pending I/O dan menutup handle perangkat HID.
pub fn close_hid_handle(handle: u64) -> Option<i32> {
    if !is_hid_handle(handle) {
        return None;
    }
    // SAFETY: Membatalkan seluruh operasi tertunda pada `handle` sebelum `close_device`.
    let _ = unsafe { cancel_hid_overlapped(handle, core::ptr::null()) };
    let ok = active_hid_hook().is_some_and(|hook| hook.close_device(handle));
    set_current_last_error(if ok { 0 } else { ERROR_INVALID_HANDLE });
    Some(i32::from(ok))
}

#[cfg(test)]
fn last_hid_error_for_test() -> u32 {
    LAST_HID_ERROR_TEST.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    struct MockHidHook {
        next_mode: AtomicU32,
        cancelled: AtomicBool,
        closed: AtomicBool,
    }

    impl HidDeviceHook for MockHidHook {
        fn open_device(&self, path_utf8: &[u8], _overlapped: bool) -> Option<u64> {
            if is_hid_device_path_bytes(path_utf8) {
                Some(HID_HANDLE_BASE)
            } else {
                None
            }
        }

        fn read_report(&self, handle: u64, dst: &mut [u8], _overlapped: bool) -> HidReadOutcome {
            if handle != HID_HANDLE_BASE {
                return HidReadOutcome::Disconnected;
            }
            match self.next_mode.load(Ordering::Acquire) {
                1 => {
                    let n = dst.len().min(16);
                    if n > 0 {
                        dst[0] = 1;
                    }
                    HidReadOutcome::Ready(n)
                }
                2 => HidReadOutcome::Disconnected,
                _ => HidReadOutcome::Pending,
            }
        }

        fn poll_overlapped(&self, handle: u64, _wait: bool, dst: &mut [u8]) -> HidReadOutcome {
            self.read_report(handle, dst, true)
        }

        fn write_report(&self, handle: u64, src: &[u8]) -> Option<usize> {
            if handle == HID_HANDLE_BASE && src.len() >= 8 {
                Some(8)
            } else {
                None
            }
        }

        fn cancel_io(&self, handle: u64) -> bool {
            if handle == HID_HANDLE_BASE {
                self.cancelled.store(true, Ordering::Release);
                true
            } else {
                false
            }
        }

        fn close_device(&self, handle: u64) -> bool {
            if handle == HID_HANDLE_BASE {
                self.closed.store(true, Ordering::Release);
                true
            } else {
                false
            }
        }

        fn query_device_path(&self, handle: u64, out: &mut [u8; 128]) -> Option<usize> {
            if handle != HID_HANDLE_BASE {
                return None;
            }
            let p =
                br"\\?\hid#vid_045e&pid_02ff&ig_00#slot_0#{4d1e55b2-f16f-11cf-88cb-001111000030}";
            let n = p.len().min(out.len());
            out[..n].copy_from_slice(&p[..n]);
            Some(n)
        }

        fn query_slot(&self, handle: u64) -> Option<usize> {
            (handle == HID_HANDLE_BASE).then_some(0)
        }
    }

    static MOCK_HOOK: MockHidHook = MockHidHook {
        next_mode: AtomicU32::new(0),
        cancelled: AtomicBool::new(false),
        closed: AtomicBool::new(false),
    };
    static TEST_LOCK: FutexLock<()> = FutexLock::new(());

    #[test]
    fn hid_hook_path_and_handle_detection() {
        assert!(is_hid_device_path_bytes(
            br"\\?\hid#vid_045e&pid_02ff&ig_00#slot_0#"
        ));
        assert!(is_hid_device_path_bytes(
            br"\\?\HID#VID_1209&PID_0001#slot_4#"
        ));
        assert!(!is_hid_device_path_bytes(br"C:\file.txt"));
        assert!(!is_hid_device_path_bytes(br"\\.\pipe\foo"));
        assert!(is_hid_handle(HID_HANDLE_BASE));
        assert!(is_hid_handle(HID_HANDLE_END));
        assert!(!is_hid_handle(HID_HANDLE_BASE - 1));
        assert!(!is_hid_handle(HID_HANDLE_END + 1));
    }

    #[test]
    fn hid_hook_routes_overlapped_pending_complete_and_cancel() {
        let _guard = TEST_LOCK.lock();
        set_active_hid_hook(Some(&MOCK_HOOK));
        MOCK_HOOK.next_mode.store(0, Ordering::Release);
        MOCK_HOOK.cancelled.store(false, Ordering::Release);
        MOCK_HOOK.closed.store(false, Ordering::Release);

        let h = open_hid_if_matching(br"\\?\hid#vid_045e&pid_02ff&ig_00#slot_0#", true);
        assert_eq!(h, Some(HID_HANDLE_BASE));

        let mut buf = [0u8; 16];
        let mut ov = OverlappedLayout::default();
        let mut bytes = 0u32;
        // SAFETY: `buf`, `bytes`, dan `ov` lokal stack valid selama test.
        assert_eq!(
            unsafe {
                handle_hid_read_file(HID_HANDLE_BASE, buf.as_mut_ptr(), 16, &mut bytes, &mut ov)
            },
            0
        );
        assert_eq!(ov.internal, STATUS_PENDING);
        // SAFETY: `ov` lokal stack valid.
        assert_eq!(
            unsafe { poll_hid_overlapped(HID_HANDLE_BASE, &ov, false) },
            Some(false)
        );

        MOCK_HOOK.next_mode.store(1, Ordering::Release);
        // SAFETY: `ov` lokal stack valid.
        assert_eq!(
            unsafe { poll_hid_overlapped(HID_HANDLE_BASE, &ov, true) },
            Some(true)
        );
        assert_eq!(ov.internal, 0);
        assert_eq!(ov.internal_high, 16);
        assert_eq!(buf[0], 1);

        MOCK_HOOK.next_mode.store(0, Ordering::Release);
        let mut ov_cancel = OverlappedLayout::default();
        // SAFETY: `buf`, `bytes`, dan `ov_cancel` lokal stack valid selama test.
        assert_eq!(
            unsafe {
                handle_hid_read_file(
                    HID_HANDLE_BASE,
                    buf.as_mut_ptr(),
                    16,
                    &mut bytes,
                    &mut ov_cancel,
                )
            },
            0
        );
        // SAFETY: `ov_cancel` lokal stack valid.
        assert_eq!(
            unsafe { cancel_hid_overlapped(HID_HANDLE_BASE, &ov_cancel) },
            Some(1)
        );
        assert_eq!(ov_cancel.internal, STATUS_CANCELLED);
        assert!(MOCK_HOOK.cancelled.load(Ordering::Acquire));
        assert_eq!(close_hid_handle(HID_HANDLE_BASE), Some(1));
        assert!(MOCK_HOOK.closed.load(Ordering::Acquire));
        set_active_hid_hook(None);
    }

    #[test]
    fn hid_hook_disconnected_read_returns_error_device_not_connected() {
        let _guard = TEST_LOCK.lock();
        set_active_hid_hook(Some(&MOCK_HOOK));
        MOCK_HOOK.next_mode.store(2, Ordering::Release);
        let mut buf = [0u8; 16];
        let mut bytes = 0u32;
        // SAFETY: `buf` dan `bytes` lokal stack valid selama test.
        let rc = unsafe {
            handle_hid_read_file(
                HID_HANDLE_BASE,
                buf.as_mut_ptr(),
                16,
                &mut bytes,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(last_hid_error_for_test(), ERROR_DEVICE_NOT_CONNECTED);
        set_active_hid_hook(None);
    }

    #[test]
    fn hid_hook_pending_table_full_fails_with_no_system_resources() {
        let _guard = TEST_LOCK.lock();
        set_active_hid_hook(Some(&MOCK_HOOK));
        MOCK_HOOK.next_mode.store(0, Ordering::Release);
        let mut buf = [0u8; 16];
        let mut bytes = 0u32;
        let mut ovs = [OverlappedLayout::default(); MAX_PENDING_HID_READS + 1];
        for ov in &mut ovs[..MAX_PENDING_HID_READS] {
            // SAFETY: `buf`, `bytes`, dan `ov` lokal stack valid selama test.
            let rc = unsafe {
                handle_hid_read_file(HID_HANDLE_BASE, buf.as_mut_ptr(), 16, &mut bytes, ov)
            };
            assert_eq!(rc, 0);
            assert_eq!(last_hid_error_for_test(), ERROR_IO_PENDING);
        }
        // SAFETY: slot ke-65 harus gagal dengan `ERROR_NO_SYSTEM_RESOURCES`.
        let rc_full = unsafe {
            handle_hid_read_file(
                HID_HANDLE_BASE,
                buf.as_mut_ptr(),
                16,
                &mut bytes,
                &mut ovs[MAX_PENDING_HID_READS],
            )
        };
        assert_eq!(rc_full, 0);
        assert_eq!(last_hid_error_for_test(), ERROR_NO_SYSTEM_RESOURCES);
        // SAFETY: bersihkan seluruh slot tertunda.
        let _ = unsafe { cancel_hid_overlapped(HID_HANDLE_BASE, core::ptr::null()) };
        set_active_hid_hook(None);
    }
}
