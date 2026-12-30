// Copyright (c) budicuy by dolphin developer 2026
//! `PeekMessage`, `GetMessage`, `DispatchMessage`, `SendMessage`, `GetSystemMetrics`, `ShowWindow`, dan `GetMessage*`.

use super::*;


use windows_runtime::input::window_types::{
    MsgLayout, PointLayout, RectLayout, WM_QUIT, WindowClassRecord, WindowHandle,
};


use crate::backend::wayland::WaylandConnection;


pub(super) fn peek_message_inner(
    msg_out: *mut MsgLayout,
    hwnd: u64,
    msg_min: u32,
    msg_max: u32,
    remove_flags: u32,
) -> i32 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let primary_hwnd = pick_primary_hwnd(&guard);
    let should_pump_wayland = guard.wayland.is_some()
        && (guard.hwnd_owner_tids.is_empty()
            || guard.owner_tid_for_hwnd(primary_hwnd) == Some(cur_tid));
    if should_pump_wayland {
        pump_wayland_into_state(&mut guard);
    }
    guard.pump_expired_timers_for_tid(cur_tid);
    let found = guard
        .queue_for_tid_mut(cur_tid)
        .peek(hwnd, msg_min, msg_max, remove_flags)
        .or_else(|| {
            if guard.hwnd_owner_tids.is_empty()
                || (hwnd != 0 && guard.owner_tid_for_hwnd(hwnd).is_none())
            {
                guard.msg_queue.peek(hwnd, msg_min, msg_max, remove_flags)
            } else {
                None
            }
        });
    if let Some(msg) = found {
        if (remove_flags & 1) != 0 {
            guard.last_msg_pos = msg.pt;
            if msg.time != 0 {
                guard.last_msg_time = msg.time;
            }
        }
        if !msg_out.is_null() {
            // SAFETY: `msg_out` writable 48 byte sesuai ABI `MSG` Win64.
            unsafe { msg_out.write(msg) };
        }
        1
    } else {
        0
    }
}

pub(super) extern "win64" fn user32_peek_message_a(
    msg_out: *mut MsgLayout,
    hwnd: u64,
    min: u32,
    max: u32,
    flags: u32,
) -> i32 {
    peek_message_inner(msg_out, hwnd, min, max, flags)
}
pub(super) extern "win64" fn user32_get_message_w(
    msg_out: *mut MsgLayout,
    hwnd: u64,
    min: u32,
    max: u32,
) -> i32 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    loop {
        if peek_message_inner(msg_out, hwnd, min, max, 1) != 0 {
            if !msg_out.is_null() {
                // SAFETY: `msg_out` baru ditulis oleh `peek_message_inner`.
                if unsafe { (*msg_out).message } == WM_QUIT {
                    return 0;
                }
            }
            return 1;
        }
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.pump_expired_timers_for_tid(cur_tid);
        if guard.has_pending_msg_for_tid(cur_tid) {
            continue;
        }
        let base_wait = std::time::Duration::from_millis(if guard.wayland.is_some() { 4 } else { 10 });
        let wait_dur = guard
            .next_timer_wait_for_tid(cur_tid)
            .map_or(base_wait, |t| t.min(base_wait));
        let _ = MSG_WAKE_CV.wait_timeout(guard, wait_dur);
    }
}
pub(super) extern "win64" fn user32_translate_message(_msg: *const MsgLayout) -> i32 {
    1
}
pub(super) extern "win64" fn user32_dispatch_message_w(msg_ptr: *const MsgLayout) -> i64 {
    if msg_ptr.is_null() {
        return 0;
    }
    // SAFETY: `msg_ptr` readable 48 byte.
    let msg = unsafe { *msg_ptr };
    if msg.message == WM_TIMER && msg.l_param != 0 {
        let addr_u64 = msg.l_param.cast_unsigned();
        if let Ok(addr) = usize::try_from(addr_u64) {
            let ptr = core::ptr::with_exposed_provenance::<()>(addr);
            // SAFETY: `msg.l_param` adalah `TIMERPROC` Win64 yang didaftarkan melalui `SetTimer`.
            let timer_cb: extern "win64" fn(u64, u32, u64, u32) =
                unsafe { core::mem::transmute(ptr) };
            timer_cb(msg.hwnd, WM_TIMER, msg.w_param, msg.time);
            return 0;
        }
    }
    let wnd_proc = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .registry
            .get(WindowHandle(msg.hwnd))
            .map(|w| w.window_proc)
            .unwrap_or(0)
    };
    call_wndproc_unlocked(wnd_proc, msg.hwnd, msg.message, msg.w_param, msg.l_param)
}
pub(super) extern "win64" fn user32_send_message_w(hwnd: u64, msg: u32, w_param: u64, l_param: i64) -> i64 {
    let wnd_proc = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .registry
            .get(WindowHandle(hwnd))
            .map(|w| w.window_proc)
            .unwrap_or(0)
    };
    call_wndproc_unlocked(wnd_proc, hwnd, msg, w_param, l_param)
}
pub(super) extern "win64" fn user32_send_message_timeout_w(
    hwnd: u64,
    msg: u32,
    wp: u64,
    lp: i64,
    _flags: u32,
    _timeout: u32,
    res_out: *mut i64,
) -> i64 {
    let res = user32_send_message_w(hwnd, msg, wp, lp);
    if !res_out.is_null() {
        // SAFETY: `res_out` writable 8 byte.
        unsafe { res_out.write(res) };
    }
    1
}
pub(super) extern "win64" fn user32_call_window_proc_w(
    prev: u64,
    hwnd: u64,
    msg: u32,
    wp: u64,
    lp: i64,
) -> i64 {
    call_wndproc_unlocked(prev, hwnd, msg, wp, lp)
}
pub(super) extern "win64" fn user32_post_quit_message(exit_code: i32) {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let pt = guard.cursor_pos;
    let time = guard.last_msg_time;
    guard.queue_for_tid_mut(cur_tid).push(MsgLayout {
        hwnd: 0,
        message: WM_QUIT,
        padding0: 0,
        w_param: u64::from(u32::from_ne_bytes(exit_code.to_ne_bytes())),
        l_param: 0,
        time,
        pt,
        padding1: 0,
    });
    MSG_WAKE_CV.notify_all();
}
pub(super) extern "win64" fn user32_get_async_key_state(vk: i32) -> i16 {
    let Ok(idx) = u8::try_from(vk) else {
        return 0;
    };
    GLOBAL_KEY_BITMAP.get_async_key_state(idx)
}
pub(super) extern "win64" fn user32_get_key_state(vk: i32) -> i16 {
    let Ok(idx) = u8::try_from(vk) else {
        return 0;
    };
    GLOBAL_KEY_BITMAP.get_key_state(idx)
}
pub(super) extern "win64" fn user32_get_window_long_ptr_w(hwnd: u64, index: i32) -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .registry
        .get_window_long(WindowHandle(hwnd), index)
        .unwrap_or(0)
}
pub(super) extern "win64" fn user32_set_window_long_ptr_w(hwnd: u64, index: i32, value: u64) -> u64 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .registry
        .set_window_long(WindowHandle(hwnd), index, value)
        .unwrap_or(0)
}
pub(super) extern "win64" fn user32_get_window_long_a(hwnd: u64, index: i32) -> u32 {
    u32::try_from(user32_get_window_long_ptr_w(hwnd, index) & 0xFFFF_FFFF).unwrap_or(0)
}
pub(super) extern "win64" fn user32_set_window_long_a(hwnd: u64, index: i32, value: u32) -> u32 {
    u32::try_from(user32_set_window_long_ptr_w(hwnd, index, u64::from(value)) & 0xFFFF_FFFF)
        .unwrap_or(0)
}
pub(super) extern "win64" fn user32_get_system_metrics(index: i32) -> i32 {
    let (w, h) = primary_output_dimensions();
    match index {
        0 | 78 => w,      // SM_CXSCREEN / SM_CXVIRTUALSCREEN
        1 | 79 => h,      // SM_CYSCREEN / SM_CYVIRTUALSCREEN
        11..=14 => 32,    // SM_CXICON / SM_CYICON / SM_CXCURSOR / SM_CYCURSOR (96 DPI)
        49 | 50 => 16,    // SM_CXSMICON / SM_CYSMICON (96 DPI)
        80 => 1,          // SM_CMONITORS
        _ => 0,
    }
}
pub(super) extern "win64" fn user32_get_cursor_pos(pt_out: *mut PointLayout) -> i32 {
    if pt_out.is_null() {
        return 0;
    }
    let pt = state_lock().lock().unwrap_or_else(|e| e.into_inner()).cursor_pos;
    // SAFETY: `pt_out` writable 8 byte.
    unsafe { pt_out.write(pt) };
    1
}
pub(super) extern "win64" fn user32_set_cursor_pos(x: i32, y: i32) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.cursor_pos = PointLayout { x, y };
    let now_ms = guard.last_msg_time;
    let prev_mode = guard.hub.pointer_fsm.mode();
    guard.hub.pointer_fsm.on_set_cursor_pos(x, y, now_ms);
    if guard.hub.pointer_fsm.mode() != prev_mode {
        let hwnd = pick_primary_hwnd(&guard);
        sync_pointer_constraint_to_wayland(&mut guard, hwnd);
    }
    1
}
pub(super) extern "win64" fn user32_client_to_screen(_hwnd: u64, _pt: *mut PointLayout) -> i32 {
    1
}
pub(super) extern "win64" fn user32_screen_to_client(_hwnd: u64, _pt: *mut PointLayout) -> i32 {
    1
}
pub(super) extern "win64" fn user32_copy_rect(dst: *mut RectLayout, src: *const RectLayout) -> i32 {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    // SAFETY: `src` readable dan `dst` writable 16 byte.
    unsafe { dst.write(*src) };
    1
}
pub(super) extern "win64" fn user32_pt_in_rect(rect: *const RectLayout, pt: PointLayout) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: `rect` readable 16 byte.
    let r = unsafe { *rect };
    i32::from(pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom)
}
pub(super) extern "win64" fn user32_show_window(hwnd: u64, cmd: i32) -> i32 {
    let info = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let is_msg_only = g.message_only_hwnds.contains(&hwnd);
        let rec_info = g.registry.get(WindowHandle(hwnd)).map(|r| {
            (
                r.window_proc,
                r.client_rect.right.saturating_sub(r.client_rect.left),
                r.client_rect.bottom.saturating_sub(r.client_rect.top),
            )
        });
        if rec_info.is_some() && cmd != 0 && !is_msg_only {
            let _ = ensure_wayland_window_for_hwnd(&mut g, hwnd);
            g.active_hwnd = hwnd;
            g.focus_hwnd = hwnd;
        }
        rec_info
    };
    if let Some((wnd_proc, w, h)) = info
        && wnd_proc != 0
    {
        if cmd != 0 {
            deliver_window_activation_messages(wnd_proc, hwnd, w, h);
        } else {
            let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SHOWWINDOW, 0, 0);
        }
    }
    1
}
pub(super) extern "win64" fn user32_update_window(_hwnd: u64) -> i32 {
    1
}
pub(super) extern "win64" fn user32_validate_rect(_hwnd: u64, _rect: *const RectLayout) -> i32 {
    1
}
pub(super) extern "win64" fn user32_is_window_visible(hwnd: u64) -> i32 {
    user32_is_window(hwnd)
}
pub(super) extern "win64" fn user32_is_iconic(_hwnd: u64) -> i32 {
    0
}
pub(super) extern "win64" fn user32_get_active_window() -> u64 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if g.active_hwnd != 0 {
        g.active_hwnd
    } else {
        g.registry.foreground_window().map(|h| h.0).unwrap_or(0)
    }
}
pub(super) extern "win64" fn user32_set_active_window(hwnd: u64) -> u64 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = if g.active_hwnd != 0 {
        g.active_hwnd
    } else {
        g.registry.foreground_window().map(|h| h.0).unwrap_or(0)
    };
    g.active_hwnd = hwnd;
    prev
}
pub(super) extern "win64" fn user32_get_focus() -> u64 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    pick_primary_hwnd(&g)
}
pub(super) extern "win64" fn user32_set_focus(hwnd: u64) -> u64 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = g.focus_hwnd;
    g.focus_hwnd = hwnd;
    prev
}
pub(super) extern "win64" fn user32_set_foreground_window(hwnd: u64) -> i32 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    g.active_hwnd = hwnd;
    1
}
pub(super) extern "win64" fn user32_set_capture(hwnd: u64) -> u64 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = g.capture_hwnd;
    g.capture_hwnd = hwnd;
    prev
}
pub(crate) extern "win64" fn user32_get_capture() -> u64 {
    state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .capture_hwnd
}
pub(super) extern "win64" fn user32_release_capture() -> i32 {
    state_lock().lock().unwrap_or_else(|e| e.into_inner()).capture_hwnd = 0;
    1
}
pub(super) extern "win64" fn user32_get_desktop_window() -> u64 {
    DESKTOP_WINDOW_HANDLE
}
pub(crate) extern "win64" fn user32_get_dc(hwnd: u64) -> u64 {
    let target_hwnd = if hwnd != 0 {
        hwnd
    } else {
        DESKTOP_WINDOW_HANDLE
    };
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let hdc = g.next_dc_handle;
    g.next_dc_handle = g.next_dc_handle.checked_add(1).unwrap_or(DC_HANDLE_BASE);
    if g.dc_windows.len() >= MAX_TRACKED_DCS {
        let _ = g.dc_windows.remove(0);
    }
    g.dc_windows.push((hdc, target_hwnd));
    hdc
}
pub(super) extern "win64" fn user32_release_dc(_hwnd: u64, hdc: u64) -> i32 {
    if hdc == 0 {
        return 0;
    }
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = g.dc_windows.iter().rposition(|&(h, _)| h == hdc) {
        let _ = g.dc_windows.swap_remove(pos);
    }
    1
}
pub(super) extern "win64" fn user32_get_parent(_hwnd: u64) -> u64 {
    0
}
pub(super) extern "win64" fn user32_get_window_thread_process_id(hwnd: u64, pid_out: *mut u32) -> u32 {
    let pid = linux_host::platform::syscall::sys_getpid();
    if !pid_out.is_null() {
        // SAFETY: `pid_out` writable 4 byte.
        unsafe { pid_out.write(pid) };
    }
    state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .owner_tid_for_hwnd(hwnd)
        .unwrap_or_else(linux_host::platform::syscall::sys_gettid)
}
pub(super) extern "win64" fn user32_monitor_from_window(_hwnd: u64, _flags: u32) -> u64 {
    PRIMARY_MONITOR_HANDLE
}
pub(super) extern "win64" fn user32_monitor_from_rect(_rect: *const RectLayout, _flags: u32) -> u64 {
    PRIMARY_MONITOR_HANDLE
}
pub(super) extern "win64" fn user32_get_monitor_info_a(monitor: u64, info: *mut MonitorInfoLayout) -> i32 {
    if info.is_null() || monitor == 0 {
        return 0;
    }
    let (w, h) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .wayland
            .as_ref()
            .map_or((1920, 1080), WaylandConnection::output_dimensions)
    };
    let rect = RectLayout {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    // SAFETY: `info` non-null readable minimal 4 byte `cb_size`.
    let cb_size = unsafe { (*info).cb_size };
    if cb_size < 40 {
        return 0;
    }
    // SAFETY: `cb_size >= 40` diverifikasi sebelum menulis `MonitorInfoLayout` (40 byte).
    unsafe {
        (*info).rc_monitor = rect;
        (*info).rc_work = rect;
        (*info).dw_flags = MONITORINFOF_PRIMARY;
        if cb_size >= MONITORINFOEXA_SIZE {
            // `MONITORINFOEXA.szDevice[32]` berada di byte offset 40 (`\\.\DISPLAY1\0`).
            let sz_device = info.cast::<u8>().add(40);
            core::ptr::write_bytes(sz_device, 0, 32);
            let name = b"\\\\.\\DISPLAY1\0";
            core::ptr::copy_nonoverlapping(name.as_ptr(), sz_device, name.len());
        }
    }
    1
}

/// user32_enum_display_devices_a - Handler Win64 `user32.dll!EnumDisplayDevicesA`.
pub(crate) extern "win64" fn user32_enum_display_devices_a(
    device_name: *const u8,
    dev_num: u32,
    display_device: *mut DisplayDeviceALayout,
    _flags: u32,
) -> i32 {
    if dev_num != 0 || display_device.is_null() {
        return 0;
    }
    // SAFETY: `display_device` non-null readable minimal 4 byte field `cb`.
    let cb = unsafe { (*display_device).cb };
    if cb < 424 {
        return 0;
    }
    let (name, desc, flags): (&[u8], &[u8], u32) = if device_name.is_null() {
        (
            b"\\\\.\\DISPLAY1",
            b"Wayland Display Adapter",
            DISPLAY_DEVICE_ACTIVE | DISPLAY_DEVICE_PRIMARY_DEVICE,
        )
    } else {
        let mut req_buf = [0u8; 32];
        let mut req_len = 0usize;
        while req_len < req_buf.len() {
            // SAFETY: `device_name` adalah string ASCII NUL-terminated.
            let b = unsafe { device_name.add(req_len).read() };
            if b == 0 {
                break;
            }
            req_buf[req_len] = b;
            req_len += 1;
        }
        if !req_buf[..req_len].eq_ignore_ascii_case(b"\\\\.\\DISPLAY1") {
            return 0;
        }
        (
            b"\\\\.\\DISPLAY1\\Monitor0",
            b"Generic PnP Monitor",
            DISPLAY_DEVICE_ACTIVE,
        )
    };
    // SAFETY: `cb >= 424` diverifikasi sebelum menulis `DISPLAY_DEVICEA` 424 byte.
    unsafe {
        let mut out = DisplayDeviceALayout {
            cb,
            state_flags: flags,
            ..DisplayDeviceALayout::default()
        };
        let nlen = name.len().min(out.device_name.len().saturating_sub(1));
        out.device_name[..nlen].copy_from_slice(&name[..nlen]);
        let dlen = desc.len().min(out.device_string.len().saturating_sub(1));
        out.device_string[..dlen].copy_from_slice(&desc[..dlen]);
        display_device.write_unaligned(out);
    }
    1
}

/// user32_enum_display_devices_w - Handler Win64 `user32.dll!EnumDisplayDevicesW`.
pub(crate) extern "win64" fn user32_enum_display_devices_w(
    device_name: *const u16,
    dev_num: u32,
    display_device: *mut DisplayDeviceWLayout,
    _flags: u32,
) -> i32 {
    if dev_num != 0 || display_device.is_null() {
        return 0;
    }
    // SAFETY: `display_device` non-null readable minimal 4 byte field `cb`.
    let cb = unsafe { (*display_device).cb };
    if cb < 840 {
        return 0;
    }
    let (name, desc, flags): (&str, &str, u32) = if device_name.is_null() {
        (
            r"\\.\DISPLAY1",
            "Wayland Display Adapter",
            DISPLAY_DEVICE_ACTIVE | DISPLAY_DEVICE_PRIMARY_DEVICE,
        )
    } else {
        let mut req_units = [0u16; 32];
        let mut req_len = 0usize;
        while req_len < req_units.len() {
            // SAFETY: `device_name` adalah string UTF-16LE NUL-terminated.
            let u = unsafe { device_name.add(req_len).read_unaligned() };
            if u == 0 {
                break;
            }
            req_units[req_len] = u;
            req_len += 1;
        }
        let expected = b"\\\\.\\DISPLAY1";
        let matches_primary = req_len == expected.len()
            && req_units[..req_len]
                .iter()
                .zip(expected.iter())
                .all(|(&u, &e)| u <= 0x7F && u8::try_from(u).is_ok_and(|b| b.eq_ignore_ascii_case(&e)));
        if !matches_primary {
            return 0;
        }
        (
            r"\\.\DISPLAY1\Monitor0",
            "Generic PnP Monitor",
            DISPLAY_DEVICE_ACTIVE,
        )
    };
    // SAFETY: `cb >= 840` diverifikasi sebelum menulis `DISPLAY_DEVICEW` 840 byte.
    unsafe {
        let mut out = DisplayDeviceWLayout {
            cb,
            state_flags: flags,
            ..DisplayDeviceWLayout::default()
        };
        for (idx, u) in name
            .encode_utf16()
            .take(out.device_name.len().saturating_sub(1))
            .enumerate()
        {
            out.device_name[idx] = u;
        }
        for (idx, u) in desc
            .encode_utf16()
            .take(out.device_string.len().saturating_sub(1))
            .enumerate()
        {
            out.device_string[idx] = u;
        }
        display_device.write_unaligned(out);
    }
    1
}

/// user32_get_window_placement - Handler Win64 `user32.dll!GetWindowPlacement`.
pub(crate) extern "win64" fn user32_get_window_placement(
    hwnd: u64,
    placement_out: *mut WindowPlacementLayout,
) -> i32 {
    if placement_out.is_null() || hwnd == 0 {
        return 0;
    }
    let rect_opt = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.registry.get(WindowHandle(hwnd)).map(|r| r.window_rect)
    };
    let Some(rect) = rect_opt else {
        return 0;
    };
    // SAFETY: `placement_out` diverifikasi non-null dan writable 44 byte.
    unsafe {
        placement_out.write_unaligned(WindowPlacementLayout {
            length: u32::try_from(core::mem::size_of::<WindowPlacementLayout>()).unwrap_or(44),
            flags: 0,
            show_cmd: 1, // SW_SHOWNORMAL
            pt_min_position: PointLayout { x: -1, y: -1 },
            pt_max_position: PointLayout { x: -1, y: -1 },
            rc_normal_position: rect,
        });
    }
    1
}
/// WndClassWLayout - Layout ABI `WNDCLASSW` Windows x64 (72 byte fixed-width).
#[repr(C)]
pub(super) struct WndClassWLayout {
    pub(super) style: u32,
    pub(super) padding0: u32,
    pub(super) wnd_proc: u64,
    pub(super) cls_extra: i32,
    pub(super) wnd_extra: i32,
    pub(super) instance: u64,
    pub(super) icon: u64,
    pub(super) cursor: u64,
    pub(super) background: u64,
    pub(super) menu_name: *const u16,
    pub(super) class_name: *const u16,
}

const _: () = assert!(core::mem::size_of::<WndClassWLayout>() == 72);
const _: () = assert!(core::mem::offset_of!(WndClassWLayout, class_name) == 64);

pub(super) extern "win64" fn user32_register_class_w(wc: *const WndClassWLayout) -> u16 {
    if wc.is_null() {
        return 0;
    }
    // SAFETY: `wc` non-null readable 72 byte sesuai ABI `WNDCLASSW`.
    let cls = unsafe { &*wc };
    if cls.class_name.is_null() {
        return 0;
    }
    let class_name = read_wide_cstr(cls.class_name, 256);
    if class_name.is_empty() {
        return 0;
    }
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    g.registry.register_class(WindowClassRecord {
        class_name,
        window_proc: cls.wnd_proc,
        instance: cls.instance,
        style: cls.style,
        cls_extra: cls.cls_extra,
        wnd_extra: cls.wnd_extra,
    })
}
pub(super) extern "win64" fn user32_unregister_class_w(_name: *const u16, _inst: u64) -> i32 {
    1
}
pub(super) extern "win64" fn user32_get_message_time() -> i32 {
    i32::from_ne_bytes(
        state_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_msg_time
            .to_ne_bytes(),
    )
}
pub(super) extern "win64" fn user32_get_message_pos() -> u32 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let pt = if g.last_msg_pos.x != 0 || g.last_msg_pos.y != 0 {
        g.last_msg_pos
    } else {
        g.cursor_pos
    };
    let x = u32::from_ne_bytes(pt.x.to_ne_bytes()) & 0xFFFF;
    let y = u32::from_ne_bytes(pt.y.to_ne_bytes()) & 0xFFFF;
    (y << 16) | x
}
pub(super) extern "win64" fn user32_get_message_extra_info() -> i64 {
    0
}
pub(super) extern "win64" fn user32_msg_wait(
    count: u32,
    handles: *const u64,
    _wait_all: i32,
    ms: u32,
    mask: u32,
) -> u32 {
    user32_msg_wait_for_multiple_objects_ex(count, handles, ms, mask, 0)
}
pub(super) extern "win64" fn user32_ret_one() -> i32 {
    1
}
pub(super) extern "win64" fn user32_ret_zero() -> u64 {
    0
}
pub(super) extern "win64" fn user32_get_double_click_time() -> u32 {
    500
}
pub(super) extern "win64" fn user32_get_caret_blink_time() -> u32 {
    530
}
pub(super) extern "win64" fn user32_register_window_message_a(_s: *const u8) -> u32 {
    0xC001
}
