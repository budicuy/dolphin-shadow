// Copyright (c) budicuy by dolphin developer 2026
//! Clipboard Win32, `CreateWindowExA`, `SetTimer`/`KillTimer`, `LoadCursorW`, dan resolver tambahan `user32.dll`.

use super::*;

pub(super) extern "win64" fn user32_call_next_hook_ex(
    _hhk: u64,
    _n_code: i32,
    _w_param: u64,
    _l_param: i64,
) -> i64 {
    0
}

pub(super) extern "win64" fn user32_set_windows_hook_ex(
    id_hook: i32,
    lpfn: u64,
    _hmod: u64,
    dw_thread_id: u32,
) -> u64 {
    if lpfn == 0 {
        return 0;
    }
    let tid = if dw_thread_id != 0 {
        dw_thread_id
    } else {
        linux_host::platform::syscall::sys_gettid()
    };
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let handle = guard.next_hook_handle;
    guard.next_hook_handle = guard.next_hook_handle.wrapping_add(1).max(1);
    guard.win_hooks.push((handle, id_hook, lpfn, tid));
    handle
}

pub(super) extern "win64" fn user32_unhook_windows_hook_ex(hhk: u64) -> i32 {
    if hhk == 0 {
        return 0;
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let before = guard.win_hooks.len();
    guard.win_hooks.retain(|&(h, _, _, _)| h != hhk);
    i32::from(guard.win_hooks.len() < before)
}
define_traced_stub!(u32_stub_dialog_box, "user32.dll", "DialogBoxParamW", StubReturnKind::Zero);
define_traced_stub!(u32_stub_end_dialog, "user32.dll", "EndDialog", StubReturnKind::One);
define_traced_stub!(u32_stub_get_key_name, "user32.dll", "GetKeyNameTextW", StubReturnKind::Zero);
define_traced_stub!(u32_stub_get_user_obj_a, "user32.dll", "GetUserObjectInformationA", StubReturnKind::Zero);
define_traced_stub!(u32_stub_get_user_obj_w, "user32.dll", "GetUserObjectInformationW", StubReturnKind::Zero);


use linux_host::define_traced_stub;
use linux_host::debug::stub_log::StubReturnKind;
use smallvec::SmallVec;
use windows_runtime::input::window_types::{
    MsgLayout, PointLayout, RectLayout,
};




pub(super) extern "win64" fn user32_get_dc_ex(hwnd: u64, _hrgn_clip: u64, _flags: u32) -> u64 {
    user32_get_dc(hwnd)
}

pub(super) extern "win64" fn user32_is_window_unicode(hwnd: u64) -> i32 {
    user32_is_window(hwnd)
}

pub(super) extern "win64" fn user32_open_clipboard(_hwnd: u64) -> i32 {
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    refresh_clipboard_from_ipc(&mut cache);
    1
}

pub(super) extern "win64" fn user32_close_clipboard() -> i32 {
    1
}

pub(super) extern "win64" fn user32_empty_clipboard() -> i32 {
    store_shared_clipboard_utf8("");
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    free_cached_heap_ptr(&mut cache.unicode_heap_ptr);
    free_cached_heap_ptr(&mut cache.ansi_heap_ptr);
    cache.unicode_fallback.clear();
    cache.ansi_fallback.clear();
    1
}

pub(super) extern "win64" fn user32_is_clipboard_format_available(format: u32) -> i32 {
    if format != CF_UNICODETEXT && format != CF_TEXT {
        return 0;
    }
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    refresh_clipboard_from_ipc(&mut cache);
    i32::from(!cache.text_utf8.is_empty())
}

/// user32_get_clipboard_sequence_number - Mengembalikan nomor urut clipboard lintas proses.
pub(crate) extern "win64" fn user32_get_clipboard_sequence_number() -> u32 {
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    refresh_clipboard_from_ipc(&mut cache);
    cache.seq
}

pub(super) extern "win64" fn user32_get_clipboard_data(format: u32) -> u64 {
    if format != CF_UNICODETEXT && format != CF_TEXT {
        return 0;
    }
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    refresh_clipboard_from_ipc(&mut cache);
    if cache.text_utf8.is_empty() {
        return 0;
    }
    if format == CF_UNICODETEXT {
        let mut wide: Vec<u16> = cache.text_utf8.encode_utf16().collect();
        wide.push(0);
        let byte_len = wide.len().saturating_mul(2);
        free_cached_heap_ptr(&mut cache.unicode_heap_ptr);
        let ptr = linux_host::win32::kernel32::win64_heap_alloc(
            windows_runtime::Handle::PROCESS_HEAP_HANDLE.0,
            8,
            u64::try_from(byte_len).unwrap_or(2),
        );
        if !ptr.is_null() {
            // SAFETY: `ptr` dialokasikan sepanjang `byte_len` byte dan `wide` berpanjang `byte_len` byte.
            unsafe {
                core::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), ptr, byte_len);
            }
            cache.unicode_heap_ptr = ptr.addr();
            return u64::try_from(ptr.addr()).unwrap_or(0);
        }
        cache.unicode_fallback = wide;
        u64::try_from(cache.unicode_fallback.as_ptr().addr()).unwrap_or(0)
    } else {
        let mut ansi = cache.text_utf8.as_bytes().to_vec();
        ansi.push(0);
        let byte_len = ansi.len();
        free_cached_heap_ptr(&mut cache.ansi_heap_ptr);
        let ptr = linux_host::win32::kernel32::win64_heap_alloc(
            windows_runtime::Handle::PROCESS_HEAP_HANDLE.0,
            8,
            u64::try_from(byte_len).unwrap_or(1),
        );
        if !ptr.is_null() {
            // SAFETY: `ptr` dialokasikan sepanjang `byte_len` byte dan `ansi` berpanjang `byte_len` byte.
            unsafe {
                core::ptr::copy_nonoverlapping(ansi.as_ptr(), ptr, byte_len);
            }
            cache.ansi_heap_ptr = ptr.addr();
            return u64::try_from(ptr.addr()).unwrap_or(0);
        }
        cache.ansi_fallback = ansi;
        u64::try_from(cache.ansi_fallback.as_ptr().addr()).unwrap_or(0)
    }
}

pub(super) extern "win64" fn user32_set_clipboard_data(format: u32, h_mem: u64) -> u64 {
    if h_mem == 0 || (format != CF_UNICODETEXT && format != CF_TEXT) {
        return 0;
    }
    let Ok(addr) = usize::try_from(h_mem) else {
        return 0;
    };
    let text = if format == CF_UNICODETEXT {
        let ptr = core::ptr::with_exposed_provenance::<u16>(addr);
        let units = read_wide_cstr(ptr, 131_072);
        String::from_utf16_lossy(&units)
    } else {
        let ptr = core::ptr::with_exposed_provenance::<u8>(addr);
        read_ansi_lossy(ptr, 262_144)
    };
    store_shared_clipboard_utf8(&text);
    h_mem
}
pub(super) fn format_message_box_line(title: &str, text: &str) -> String {
    format!("[MSGBOX] \"{title}\": \"{text}\"")
}

pub(super) fn read_ansi_lossy(ptr: *const u8, max_len: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut bytes = Vec::new();
    for i in 0..max_len {
        // SAFETY: Pemanggil Win64 menjamin C-string null-terminated valid.
        let b = unsafe { ptr.add(i).read() };
        if b == 0 {
            break;
        }
        bytes.push(b);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub(super) extern "win64" fn u32_message_box_a(
    _hwnd: u64,
    text: *const u8,
    caption: *const u8,
    _box_type: u32,
) -> i32 {
    if crate::debug::is_enabled() {
        let title = read_ansi_lossy(caption, 256);
        let body = read_ansi_lossy(text, 1024);
        debug_log!("{}", format_message_box_line(&title, &body));
    }
    1 // IDOK
}

pub(super) extern "win64" fn u32_message_box_w(
    _hwnd: u64,
    text: *const u16,
    caption: *const u16,
    _box_type: u32,
) -> i32 {
    if crate::debug::is_enabled() {
        let title_w = read_wide_cstr(caption, 256);
        let body_w = read_wide_cstr(text, 1024);
        let title = String::from_utf16_lossy(&title_w);
        let body = String::from_utf16_lossy(&body_w);
        debug_log!("{}", format_message_box_line(&title, &body));
    }
    1 // IDOK
}

pub(super) extern "win64" fn user32_register_device_notification_w(
    recipient: u64,
    notification_filter: *const u8,
    flags: u32,
) -> u64 {
    let all_classes = (flags & DEVICE_NOTIFY_ALL_INTERFACE_CLASSES) != 0;
    let mut guid = windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID;
    if !notification_filter.is_null() {
        // SAFETY: Header `DEV_BROADCAST_HDR` minimal 12 byte; bila `dbch_devicetype == 5`, GUID di offset `+12` (total 28 byte).
        let dev_type = unsafe { notification_filter.add(4).cast::<u32>().read_unaligned() };
        if dev_type == DBT_DEVTYP_DEVICEINTERFACE {
            // SAFETY: `DEV_BROADCAST_DEVICEINTERFACE_W` menjamin GUID 16 byte pada offset `+12`.
            guid = unsafe {
                notification_filter
                    .add(12)
                    .cast::<[u8; 16]>()
                    .read_unaligned()
            };
        }
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let handle = guard.next_dev_notif_handle;
    guard.next_dev_notif_handle = guard.next_dev_notif_handle.saturating_add(1);
    guard
        .dev_notifications
        .push((handle, recipient, guid, all_classes));
    handle
}

pub(super) extern "win64" fn user32_unregister_device_notification(handle: u64) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let before = guard.dev_notifications.len();
    guard.dev_notifications.retain(|&(h, _, _, _)| h != handle);
    i32::from(guard.dev_notifications.len() < before)
}

define_traced_stub!(u32_stub_load_image_w, "user32.dll", "LoadImageW", StubReturnKind::Zero);
define_traced_stub!(u32_stub_reg_pwr_notif, "user32.dll", "RegisterPowerSettingNotification", StubReturnKind::One);
define_traced_stub!(u32_stub_send_dlg_msg, "user32.dll", "SendDlgItemMessageW", StubReturnKind::Zero);
define_traced_stub!(u32_stub_set_dlg_text_a, "user32.dll", "SetDlgItemTextA", StubReturnKind::One);
define_traced_stub!(u32_stub_set_dlg_text_w, "user32.dll", "SetDlgItemTextW", StubReturnKind::One);
define_traced_stub!(u32_stub_unreg_pwr_notif, "user32.dll", "UnregisterPowerSettingNotification", StubReturnKind::One);

pub(super) extern "win64" fn user32_create_window_ex_a(
    ex_style: u32,
    class_name_a: *const u8,
    window_name_a: *const u8,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: u64,
    menu: u64,
    instance: u64,
    param: *mut u8,
) -> u64 {
    let class_w = if class_name_a.is_null() {
        SmallVec::<[u16; 128]>::new()
    } else if class_name_a.addr() <= 0xFFFF {
        SmallVec::new()
    } else {
        let s = read_ansi_lossy(class_name_a, 256);
        let mut w = windows_runtime::core::unicode::utf8_to_utf16le(&s);
        w.push(0);
        w
    };
    let title_w = if window_name_a.is_null() {
        SmallVec::<[u16; 128]>::new()
    } else {
        let s = read_ansi_lossy(window_name_a, 256);
        let mut w = windows_runtime::core::unicode::utf8_to_utf16le(&s);
        w.push(0);
        w
    };
    let class_ptr = if class_name_a.is_null() {
        core::ptr::null()
    } else if class_name_a.addr() <= 0xFFFF {
        core::ptr::with_exposed_provenance::<u16>(class_name_a.addr())
    } else {
        class_w.as_ptr()
    };
    let title_ptr = if window_name_a.is_null() {
        core::ptr::null()
    } else {
        title_w.as_ptr()
    };
    user32_create_window_ex_w(
        ex_style,
        class_ptr,
        title_ptr,
        style,
        x,
        y,
        width,
        height,
        parent,
        menu,
        instance,
        param,
    )
}

pub(super) extern "win64" fn user32_get_class_info_w(
    _instance: u64,
    _class_name: *const u16,
    _out_class: *mut u8,
) -> i32 {
    0
}

pub(super) extern "win64" fn user32_set_timer(
    hwnd: u64,
    n_id_event: u64,
    u_elapse: u32,
    lp_timer_func: u64,
) -> u64 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let elapse_ms = u_elapse.clamp(1, 0x7FFF_FFFF);
    let next_fire = std::time::Instant::now() + std::time::Duration::from_millis(u64::from(elapse_ms));
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let owner_tid = if hwnd != 0 {
        guard.owner_tid_for_hwnd(hwnd).unwrap_or(cur_tid)
    } else {
        cur_tid
    };
    let (id_event, ret_val) = if hwnd != 0 {
        let ret = if n_id_event == 0 { 1 } else { n_id_event };
        (n_id_event, ret)
    } else if n_id_event != 0
        && guard
            .timers
            .iter()
            .any(|t| t.owner_tid == owner_tid && t.hwnd == 0 && t.id_event == n_id_event)
    {
        (n_id_event, n_id_event)
    } else {
        let alloc_id = guard.next_timer_id;
        guard.next_timer_id = guard.next_timer_id.wrapping_add(1).max(1);
        (alloc_id, alloc_id)
    };
    if let Some(existing) = guard
        .timers
        .iter_mut()
        .find(|t| t.owner_tid == owner_tid && t.hwnd == hwnd && t.id_event == id_event)
    {
        existing.elapse_ms = elapse_ms;
        existing.next_fire = next_fire;
        existing.timer_proc = lp_timer_func;
    } else {
        guard.timers.push(Win32Timer {
            owner_tid,
            hwnd,
            id_event,
            elapse_ms,
            next_fire,
            timer_proc: lp_timer_func,
        });
    }
    MSG_WAKE_CV.notify_all();
    ret_val
}

pub(super) extern "win64" fn user32_kill_timer(hwnd: u64, u_id_event: u64) -> i32 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev_len = guard.timers.len();
    guard.timers.retain(|t| {
        if hwnd != 0 {
            !(t.hwnd == hwnd && t.id_event == u_id_event)
        } else {
            !(t.hwnd == 0 && t.owner_tid == cur_tid && t.id_event == u_id_event)
        }
    });
    i32::from(guard.timers.len() != prev_len)
}

pub(super) extern "win64" fn user32_get_queue_status(flags: u32) -> u32 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.pump_expired_timers_for_tid(cur_tid);
    let has_paint = guard.find_pending_paint_hwnd(cur_tid, 0).is_some();
    let has_msg = guard.has_pending_msg_for_tid(cur_tid);
    if has_msg {
        let mut qs_bits = 0x0008u32 | 0x0010u32; // QS_POSTMESSAGE | QS_TIMER
        if has_paint {
            qs_bits |= 0x0020u32; // QS_PAINT
        }
        let bits = qs_bits & flags;
        (bits << 16) | bits
    } else {
        0
    }
}

pub(super) extern "win64" fn user32_invalidate_rect(hwnd: u64, _rect: *const RectLayout, _erase: i32) -> i32 {
    if hwnd != 0 {
        state_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_needs_paint(hwnd);
    }
    1
}

pub(super) extern "win64" fn user32_load_cursor_w(_instance: u64, cursor_name: u64) -> u64 {
    if let Some((handle, shape)) = lookup_system_cursor(cursor_name) {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .custom_cursors
            .entry(handle)
            .or_insert(CursorRecord::System(shape));
        handle
    } else {
        DEFAULT_CURSOR_HANDLE
    }
}

pub(super) fn poll_wait_handles_nonblocking(count: u32, handles: *const u64) -> Option<u32> {
    if count == 0 || handles.is_null() {
        return None;
    }
    let n = usize::try_from(count).unwrap_or(0).min(64);
    for idx in 0..n {
        // SAFETY: Pemanggil Win32 menjamin `handles` readable minimal `count` entri `u64`.
        let h = unsafe { handles.add(idx).read() };
        if linux_host::win32::kernel32::win64_wait_for_single_object(h, 0) == 0 {
            return u32::try_from(idx).ok();
        }
    }
    None
}

pub(super) extern "win64" fn user32_msg_wait_for_multiple_objects_ex(
    count: u32,
    handles: *const u64,
    milliseconds: u32,
    _wake_mask: u32,
    _flags: u32,
) -> u32 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    if let Some(signaled_idx) = poll_wait_handles_nonblocking(count, handles) {
        return signaled_idx;
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.pump_expired_timers_for_tid(cur_tid);
    if guard.has_pending_msg_for_tid(cur_tid) {
        return count; // WAIT_OBJECT_0 + count
    }
    if milliseconds > 0 {
        let total_ms = if milliseconds == u32::MAX {
            10u64
        } else {
            u64::from(milliseconds)
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(total_ms);
        loop {
            if count > 0 {
                drop(guard);
                if let Some(signaled_idx) = poll_wait_handles_nonblocking(count, handles) {
                    return signaled_idx;
                }
                guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            }
            guard.pump_expired_timers_for_tid(cur_tid);
            if guard.has_pending_msg_for_tid(cur_tid) {
                return count;
            }
            let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
                break;
            };
            if rem.is_zero() {
                break;
            }
            let max_slice = std::time::Duration::from_millis(if count > 0 { 2 } else { 10 });
            let wait_dur = guard
                .next_timer_wait_for_tid(cur_tid)
                .map_or(rem, |tr| rem.min(tr))
                .min(max_slice);
            let (g, _) = MSG_WAKE_CV
                .wait_timeout(guard, wait_dur)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
        guard.pump_expired_timers_for_tid(cur_tid);
        if guard.has_pending_msg_for_tid(cur_tid) {
            return count;
        }
    }
    0x0000_0102 // WAIT_TIMEOUT
}

pub(crate) extern "win64" fn user32_post_message_w(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i32 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let target_tid = g
        .owner_tid_for_hwnd(hwnd)
        .unwrap_or_else(linux_host::platform::syscall::sys_gettid);
    g.queue_for_tid_mut(target_tid).push(MsgLayout {
        hwnd,
        message: msg,
        padding0: 0,
        w_param,
        l_param,
        time: 0,
        pt: PointLayout { x: 0, y: 0 },
        padding1: 0,
    });
    MSG_WAKE_CV.notify_all();
    1
}

/// user32_post_thread_message_w - Mengirim pesan ke antrean pesan milik `thread_id` tertentu.
pub(crate) extern "win64" fn user32_post_thread_message_w(
    thread_id: u32,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i32 {
    let target_tid = if thread_id != 0 {
        thread_id
    } else {
        linux_host::platform::syscall::sys_gettid()
    };
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    g.queue_for_tid_mut(target_tid).push(MsgLayout {
        hwnd: 0,
        message: msg,
        padding0: 0,
        w_param,
        l_param,
        time: 0,
        pt: PointLayout { x: 0, y: 0 },
        padding1: 0,
    });
    MSG_WAKE_CV.notify_all();
    1
}

pub(super) extern "win64" fn user32_send_input(_count: u32, _inputs: *const u8, _size: i32) -> u32 {
    0
}

pub(super) extern "win64" fn user32_set_process_dpi_aware() -> i32 {
    1
}

pub(super) extern "win64" fn user32_unregister_class_a(_class_name: *const u8, _instance: u64) -> i32 {
    1
}

pub(super) extern "win64" fn user32_window_from_dc(hdc: u64) -> u64 {
    if hdc == 0 {
        return 0;
    }
    state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .dc_windows
        .iter()
        .rev()
        .find_map(|&(dc, hwnd)| if dc == hdc { Some(hwnd) } else { None })
        .unwrap_or(0)
}

pub(super) fn resolve_user32_ext_base(name: &str) -> Option<usize> {
    if let Some(addr) = dialog::resolve_dialog_symbol(name) {
        return Some(addr);
    }
    let raw = match name {
        "BeginPaint" => (user32_begin_paint as *const ()).addr(),
        "CreateWindowExA" => (user32_create_window_ex_a as *const ()).addr(),
        "EndPaint" => (user32_end_paint as *const ()).addr(),
        "GetClassInfoW" => (user32_get_class_info_w as *const ()).addr(),
        "GetQueueStatus" => (user32_get_queue_status as *const ()).addr(),
        "InvalidateRect" => (user32_invalidate_rect as *const ()).addr(),
        "RedrawWindow" => (user32_redraw_window as *const ()).addr(),
        "LoadCursorW" => (user32_load_cursor_w as *const ()).addr(),
        "MsgWaitForMultipleObjectsEx" => {
            (user32_msg_wait_for_multiple_objects_ex as *const ()).addr()
        }
        "PostMessageA" | "PostMessageW" => (user32_post_message_w as *const ()).addr(),
        "SendInput" => (user32_send_input as *const ()).addr(),
        "SetProcessDPIAware" => (user32_set_process_dpi_aware as *const ()).addr(),
        "UnregisterClassA" => (user32_unregister_class_a as *const ()).addr(),
        "WindowFromDC" => (user32_window_from_dc as *const ()).addr(),
        "KillTimer" => (user32_kill_timer as *const ()).addr(),
        "SetTimer" => (user32_set_timer as *const ()).addr(),
        "DestroyCursor" | "DestroyIcon" => (user32_destroy_icon as *const ()).addr(),
        "AllowSetForegroundWindow" | "TrackMouseEvent" => {
            (user32_ret_one as *const ()).addr()
        }
        "SetWindowTextW" => (controls::user32_set_window_text_w as *const ()).addr(),
        "SetWindowTextA" => (controls::user32_set_window_text_a as *const ()).addr(),
        "GetWindowTextW" => (controls::user32_get_window_text_w as *const ()).addr(),
        "GetWindowTextLengthW" => (controls::user32_get_window_text_length_w as *const ()).addr(),
        "FillRect" => (controls::user32_fill_rect as *const ()).addr(),
        "DrawTextW" => (controls::user32_draw_text_w as *const ()).addr(),
        "DrawTextExW" => (controls::user32_draw_text_ex_w as *const ()).addr(),
        "UpdateLayeredWindow" => (controls::user32_update_layered_window as *const ()).addr(),
        "SetLayeredWindowAttributes" => {
            (controls::user32_set_layered_window_attributes as *const ()).addr()
        }
        "MapWindowPoints" => (controls::user32_map_window_points as *const ()).addr(),
        "IsChild" => (controls::user32_is_child as *const ()).addr(),
        "SetParent" => (controls::user32_set_parent as *const ()).addr(),
        "GetSysColor" => (controls::user32_get_sys_color as *const ()).addr(),
        "GetSysColorBrush" => (controls::user32_get_sys_color_brush as *const ()).addr(),
        "WindowFromPoint" => (controls::user32_window_from_point as *const ()).addr(),
        "SystemParametersInfoW" => (user32_system_parameters_info_w as *const ()).addr(),
        "ClipCursor" => (user32_clip_cursor as *const ()).addr(),
        "GetClipCursor" => (user32_get_clip_cursor as *const ()).addr(),
        "DragDetect" => (user32_drag_detect as *const ()).addr(),
        "SwapMouseButton" => (user32_swap_mouse_button as *const ()).addr(),
        "RegisterRawInputDevices" => (user32_register_raw_input_devices as *const ()).addr(),
        "CallNextHookEx" => (user32_call_next_hook_ex as *const ()).addr(),
        "CallWindowProcA" | "CallWindowProcW" => (user32_call_window_proc_w as *const ()).addr(),
        "DefWindowProcA" => (user32_def_window_proc_w as *const ()).addr(),
        "GetDCEx" => (user32_get_dc_ex as *const ()).addr(),
        "IsWindowUnicode" => (user32_is_window_unicode as *const ()).addr(),
        "ClientToScreen" => (user32_client_to_screen as *const ()).addr(),
        "CloseClipboard" => (user32_close_clipboard as *const ()).addr(),
        "CopyRect" => (user32_copy_rect as *const ()).addr(),
        "CreateIconIndirect" => (user32_create_icon_indirect as *const ()).addr(),
        "DialogBoxParamW" => (u32_stub_dialog_box as *const ()).addr(),
        "DispatchMessageA" | "DispatchMessageW" => (user32_dispatch_message_w as *const ()).addr(),
        "EnumChildWindows" | "EnumWindows" | "FindWindowA"
        | "LoadIconA" | "LoadIconW" => (user32_ret_zero as *const ()).addr(),
        "LoadCursorA" => (user32_load_cursor_w as *const ()).addr(),
        "GetCursor" => (user32_get_cursor as *const ()).addr(),
        "SetCursor" => (user32_set_cursor as *const ()).addr(),
        "GetClassNameA" => (user32_get_class_name_a as *const ()).addr(),
        "GetClassNameW" => (user32_get_class_name_w as *const ()).addr(),
        "MapVirtualKeyA" => (user32_map_virtual_key_a as *const ()).addr(),
        "EmptyClipboard" => (user32_empty_clipboard as *const ()).addr(),
        "EndDialog" => (u32_stub_end_dialog as *const ()).addr(),
        "EnumDisplayDevicesA" => (user32_enum_display_devices_a as *const ()).addr(),
        "GetWindowPlacement" => (user32_get_window_placement as *const ()).addr(),
        "GetActiveWindow" => (user32_get_active_window as *const ()).addr(),
        "GetAsyncKeyState" => (user32_get_async_key_state as *const ()).addr(),
        "GetCaretBlinkTime" => (user32_get_caret_blink_time as *const ()).addr(),
        "GetClipboardData" => (user32_get_clipboard_data as *const ()).addr(),
        "GetCursorPos" => (user32_get_cursor_pos as *const ()).addr(),
        "GetDC" => (user32_get_dc as *const ()).addr(),
        "GetDesktopWindow" | "GetProcessWindowStation" | "GetThreadDesktop" => {
            (user32_get_desktop_window as *const ()).addr()
        }
        "GetDoubleClickTime" => (user32_get_double_click_time as *const ()).addr(),
        "GetFocus" => (user32_get_focus as *const ()).addr(),
        "GetKeyNameTextW" => (u32_stub_get_key_name as *const ()).addr(),
        "GetKeyState" => (user32_get_key_state as *const ()).addr(),
        "GetKeyboardLayoutNameW" => (user32_get_kbd_layout_name_w as *const ()).addr(),
        "GetLastInputInfo" => (user32_get_last_input_info as *const ()).addr(),
        "GetMessageA" | "GetMessageW" => (user32_get_message_w as *const ()).addr(),
        "GetMessageExtraInfo" => (user32_get_message_extra_info as *const ()).addr(),
        "GetMessagePos" => (user32_get_message_pos as *const ()).addr(),
        "GetMessageTime" => (user32_get_message_time as *const ()).addr(),
        "GetMonitorInfoA" => (user32_get_monitor_info_a as *const ()).addr(),
        "GetParent" => (user32_get_parent as *const ()).addr(),
        "DisableProcessWindowsGhosting" => {
            (user32_disable_process_windows_ghosting as *const ()).addr()
        }
        "EnableNonClientDpiScaling" => {
            (user32_enable_non_client_dpi_scaling as *const ()).addr()
        }
        "GetRawInputBuffer" => (user32_get_raw_input_buffer as *const ()).addr(),
        "GetRawInputData" => (user32_get_raw_input_data as *const ()).addr(),
        "GetRawInputDeviceInfoA" => (user32_get_raw_input_device_info_a as *const ()).addr(),
        "GetRawInputDeviceInfoW" => (user32_get_raw_input_device_info_w as *const ()).addr(),
        "GetRawInputDeviceList" => (user32_get_raw_input_device_list as *const ()).addr(),
        "GetSystemMetrics" => (user32_get_system_metrics as *const ()).addr(),
        "GetUserObjectInformationA" => (u32_stub_get_user_obj_a as *const ()).addr(),
        "GetUserObjectInformationW" => (u32_stub_get_user_obj_w as *const ()).addr(),
        "GetWindowLongA" => (user32_get_window_long_a as *const ()).addr(),
        "GetWindowLongPtrW" => (user32_get_window_long_ptr_w as *const ()).addr(),
        "GetWindowThreadProcessId" => (user32_get_window_thread_process_id as *const ()).addr(),
        "IsClipboardFormatAvailable" => (user32_is_clipboard_format_available as *const ()).addr(),
        "IsIconic" => (user32_is_iconic as *const ()).addr(),
        "IsWindowVisible" => (user32_is_window_visible as *const ()).addr(),
        "LoadImageW" => (u32_stub_load_image_w as *const ()).addr(),
        "MessageBoxA" => (u32_message_box_a as *const ()).addr(),
        "MessageBoxW" => (u32_message_box_w as *const ()).addr(),
        "EnumThreadWindows" => (user32_enum_thread_windows as *const ()).addr(),
        "SendMessageCallbackW" => (user32_send_message_callback_w as *const ()).addr(),
        "wvsprintfA" => (user32_wvsprintf_a as *const ()).addr(),
        "MonitorFromRect" => (user32_monitor_from_rect as *const ()).addr(),
        "MonitorFromWindow" => (user32_monitor_from_window as *const ()).addr(),
        "MsgWaitForMultipleObjects" => (user32_msg_wait as *const ()).addr(),
        "OpenClipboard" => (user32_open_clipboard as *const ()).addr(),
        "PeekMessageA" | "PeekMessageW" => (user32_peek_message_a as *const ()).addr(),
        "PostQuitMessage" => (user32_post_quit_message as *const ()).addr(),
        "PtInRect" => (user32_pt_in_rect as *const ()).addr(),
        "EnableScrollBar" => (scroll::user32_enable_scroll_bar as *const ()).addr(),
        "GetScrollInfo" => (scroll::user32_get_scroll_info as *const ()).addr(),
        "GetScrollPos" => (scroll::user32_get_scroll_pos as *const ()).addr(),
        "GetScrollRange" => (scroll::user32_get_scroll_range as *const ()).addr(),
        "SetScrollInfo" => (scroll::user32_set_scroll_info as *const ()).addr(),
        "SetScrollPos" => (scroll::user32_set_scroll_pos as *const ()).addr(),
        "SetScrollRange" => (scroll::user32_set_scroll_range as *const ()).addr(),
        "ShowScrollBar" => (scroll::user32_show_scroll_bar as *const ()).addr(),
        "RegisterClassA" => (user32_register_class_a as *const ()).addr(),
        "RegisterClassExA" => (user32_register_class_ex_a as *const ()).addr(),
        "RegisterClassW" => (user32_register_class_w as *const ()).addr(),
        "RegisterDeviceNotificationW" => (user32_register_device_notification_w as *const ()).addr(),
        "RegisterPowerSettingNotification" => (u32_stub_reg_pwr_notif as *const ()).addr(),
        "RegisterWindowMessageA" => (user32_register_window_message_a as *const ()).addr(),
        "ReleaseCapture" => (user32_release_capture as *const ()).addr(),
        "ReleaseDC" => (user32_release_dc as *const ()).addr(),
        "ScreenToClient" => (user32_screen_to_client as *const ()).addr(),
        "SendDlgItemMessageW" => (u32_stub_send_dlg_msg as *const ()).addr(),
        "SendMessageA" | "SendMessageW" => (user32_send_message_w as *const ()).addr(),
        "SendMessageTimeoutA" | "SendMessageTimeoutW" => {
            (user32_send_message_timeout_w as *const ()).addr()
        }
        "SetActiveWindow" => (user32_set_active_window as *const ()).addr(),
        "SetCapture" => (user32_set_capture as *const ()).addr(),
        "SetClipboardData" => (user32_set_clipboard_data as *const ()).addr(),
        "SetCursorPos" => (user32_set_cursor_pos as *const ()).addr(),
        "SetDlgItemTextA" => (u32_stub_set_dlg_text_a as *const ()).addr(),
        "SetDlgItemTextW" => (u32_stub_set_dlg_text_w as *const ()).addr(),
        "SetFocus" => (user32_set_focus as *const ()).addr(),
        "SetForegroundWindow" => (user32_set_foreground_window as *const ()).addr(),
        "SetWindowLongA" => (user32_set_window_long_a as *const ()).addr(),
        "SetWindowLongPtrA" | "SetWindowLongPtrW" => {
            (user32_set_window_long_ptr_w as *const ()).addr()
        }
        "SetWindowsHookExA" | "SetWindowsHookExW" => (user32_set_windows_hook_ex as *const ()).addr(),
        "ShowCursor" => (user32_show_cursor as *const ()).addr(),
        "ShowWindow" => (user32_show_window as *const ()).addr(),
        "TranslateMessage" => (user32_translate_message as *const ()).addr(),
        "UnhookWindowsHookEx" => (user32_unhook_windows_hook_ex as *const ()).addr(),
        "UnregisterClassW" => (user32_unregister_class_w as *const ()).addr(),
        "UnregisterDeviceNotification" => (user32_unregister_device_notification as *const ()).addr(),
        "UnregisterPowerSettingNotification" => (u32_stub_unreg_pwr_notif as *const ()).addr(),
        "UpdateWindow" => (user32_update_window as *const ()).addr(),
        "ValidateRect" => (user32_validate_rect as *const ()).addr(),
        "wsprintfW" => (user32_wsprintf_w as *const ()).addr(),
        _ => return stubs::resolve_user32_ext_symbol(name),
    };
    Some(raw)
}

#[cfg(test)]
pub(crate) fn create_and_destroy_test_window<F: FnOnce(u64)>(run: F) {
    let class_name: [u16; 11] = [
        b'V' as u16, b'k' as u16, b'S' as u16, b'u' as u16, b'r' as u16, b'f' as u16,
        b'T' as u16, b'e' as u16, b's' as u16, b't' as u16, 0,
    ];
    let wc = WndClassExWLayout {
        cb_size: 80,
        style: 0,
        wnd_proc: 0,
        cls_extra: 0,
        wnd_extra: 0,
        instance: 0,
        icon: 0,
        cursor: 0,
        background: 0,
        menu_name: core::ptr::null(),
        class_name: class_name.as_ptr(),
        icon_sm: 0,
    };
    let atom = user32_register_class_ex_w(&wc);
    assert_ne!(atom, 0);
    let hwnd = user32_create_window_ex_w(
        0,
        class_name.as_ptr(),
        class_name.as_ptr(),
        0,
        0,
        0,
        128,
        128,
        0,
        0,
        0,
        core::ptr::null_mut(),
    );
    assert_ne!(hwnd, 0);
    run(hwnd);
    assert_eq!(user32_destroy_window(hwnd), 1);
}

