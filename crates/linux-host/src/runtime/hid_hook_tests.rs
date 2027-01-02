// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `hid_hook.rs`.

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
    assert_eq!(
        // SAFETY: `buf`, `bytes`, dan `ov` lokal stack valid selama test.
        unsafe {
            handle_hid_read_file(HID_HANDLE_BASE, buf.as_mut_ptr(), 16, &mut bytes, &mut ov)
        },
        0
    );
    assert_eq!(ov.internal, STATUS_PENDING);
    assert_eq!(
        // SAFETY: `ov` lokal stack valid.
        unsafe { poll_hid_overlapped(HID_HANDLE_BASE, &ov, false) },
        Some(false)
    );

    MOCK_HOOK.next_mode.store(1, Ordering::Release);
    assert_eq!(
        // SAFETY: `ov` lokal stack valid.
        unsafe { poll_hid_overlapped(HID_HANDLE_BASE, &ov, true) },
        Some(true)
    );
    assert_eq!(ov.internal, 0);
    assert_eq!(ov.internal_high, 16);
    assert_eq!(buf[0], 1);

    MOCK_HOOK.next_mode.store(0, Ordering::Release);
    let mut ov_cancel = OverlappedLayout::default();
    assert_eq!(
        // SAFETY: `buf`, `bytes`, dan `ov_cancel` lokal stack valid selama test.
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
    assert_eq!(
        // SAFETY: `ov_cancel` lokal stack valid.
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
