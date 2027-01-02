// Copyright (c) budicuy by dolphin developer 2026
//! `PeekMessage`, `GetMessage`, `DispatchMessage`, `SendMessage`, `GetSystemMetrics`, `ShowWindow`, dan `GetMessage*`.

use super::*;


use windows_runtime::input::window_types::{
    MsgLayout, PointLayout, RectLayout, WM_QUIT, WindowClassRecord, WindowHandle,
};


/// drain_sent_messages_for_current_thread - Mengeksekusi seluruh `SendMessage` lintas-thread untuk thread aktif.
pub(super) fn drain_sent_messages_for_current_thread() {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    loop {
        let req_opt = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = g.sent_messages.iter().position(|r| r.target_tid == cur_tid) {
                let req = g.sent_messages.remove(pos);
                let wp = g
                    .registry
                    .get(WindowHandle(req.hwnd))
                    .map(|w| w.window_proc)
                    .unwrap_or(0);
                Some((req, wp))
            } else {
                None
            }
        };
        let Some((req, wnd_proc)) = req_opt else {
            break;
        };
        let res = call_wndproc_unlocked(wnd_proc, req.hwnd, req.msg, req.w_param, req.l_param);
        req.result.store(res, core::sync::atomic::Ordering::Release);
        req.done.store(true, core::sync::atomic::Ordering::Release);
        // Sinkronisasi lock singkat mencegah lost-wakeup pada `MSG_WAKE_CV`.
        let _g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        MSG_WAKE_CV.notify_all();
    }
}

pub(super) fn peek_message_inner(
    msg_out: *mut MsgLayout,
    hwnd: u64,
    msg_min: u32,
    msg_max: u32,
    remove_flags: u32,
) -> i32 {
    drain_sent_messages_for_current_thread();
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let primary_hwnd = pick_primary_hwnd(&guard);
    let owns_any_wayland_window = guard.hwnd_owner_tids.iter().any(|&(h, tid)| {
        tid == cur_tid
            && !guard.message_only_hwnds.contains(&h)
            && !guard.child_hwnds.contains(&h)
            && lookup_native_window_id(&guard.registry, h).is_some_and(|n| n != 0)
    });
    let should_pump_wayland = guard.wayland.is_some()
        && (guard.hwnd_owner_tids.is_empty()
            || owns_any_wayland_window
            || guard.owner_tid_for_hwnd(primary_hwnd) == Some(cur_tid));
    if should_pump_wayland {
        pump_wayland_into_state(&mut guard);
    }
    super::overlay_ipc::drain_publisher_events(&mut guard);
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
        let paint_in_range =
            (msg_min == 0 && msg_max == 0) || (WM_PAINT >= msg_min && WM_PAINT <= msg_max);
        if paint_in_range && let Some(paint_hwnd) = guard.find_pending_paint_hwnd(cur_tid, hwnd) {
            if (remove_flags & 1) != 0 {
                guard.clear_needs_paint(paint_hwnd);
            }
            let msg = MsgLayout {
                hwnd: paint_hwnd,
                message: WM_PAINT,
                padding0: 0,
                w_param: 0,
                l_param: 0,
                time: guard.last_msg_time,
                pt: guard.cursor_pos,
                padding1: 0,
            };
            if !msg_out.is_null() {
                // SAFETY: `msg_out` writable 48 byte sesuai ABI `MSG` Win64.
                unsafe { msg_out.write(msg) };
            }
            return 1;
        }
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
        let base_wait = std::time::Duration::from_millis(
            if guard.wayland.is_some() || guard.overlay_ipc.has_active_published() {
                4
            } else {
                10
            },
        );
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
    let (wnd_proc, auto_focus_edit) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let wp = guard
            .registry
            .get(WindowHandle(msg.hwnd))
            .map(|w| w.window_proc)
            .unwrap_or(0);
        let is_unfocused_edit = msg.message == 0x0201 /* WM_LBUTTONDOWN */
            && guard.focus_hwnd != msg.hwnd
            && guard.child_hwnds.contains(&msg.hwnd)
            && guard
                .registry
                .get(WindowHandle(msg.hwnd))
                .is_some_and(|w| wide_to_utf8_string(&w.class_name).eq_ignore_ascii_case("edit"));
        (wp, is_unfocused_edit)
    };
    if auto_focus_edit {
        let _ = user32_set_focus(msg.hwnd);
    }
    call_wndproc_unlocked(wnd_proc, msg.hwnd, msg.message, msg.w_param, msg.l_param)
}
pub(super) extern "win64" fn user32_send_message_w(hwnd: u64, msg: u32, w_param: u64, l_param: i64) -> i64 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let (wnd_proc, owner_tid) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let wp = guard
            .registry
            .get(WindowHandle(hwnd))
            .map(|w| w.window_proc)
            .unwrap_or(0);
        let ot = guard.owner_tid_for_hwnd(hwnd).unwrap_or(cur_tid);
        (wp, ot)
    };
    if cur_tid != owner_tid && hwnd != 0 && wnd_proc != 0 {
        let done = std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let result = std::sync::Arc::new(core::sync::atomic::AtomicI64::new(0));
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.sent_messages.push(SentMessageRequest {
                target_tid: owner_tid,
                hwnd,
                msg,
                w_param,
                l_param,
                done: std::sync::Arc::clone(&done),
                result: std::sync::Arc::clone(&result),
            });
            MSG_WAKE_CV.notify_all();
        }
        loop {
            if done.load(core::sync::atomic::Ordering::Acquire) {
                return result.load(core::sync::atomic::Ordering::Acquire);
            }
            drain_sent_messages_for_current_thread();
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            if done.load(core::sync::atomic::Ordering::Acquire) {
                return result.load(core::sync::atomic::Ordering::Acquire);
            }
            if g.registry.get(WindowHandle(hwnd)).is_none() {
                g.sent_messages.retain(|r| !std::sync::Arc::ptr_eq(&r.done, &done));
                return 0;
            }
            if g.has_pending_sent_for_tid(cur_tid) {
                continue;
            }
            let _ = MSG_WAKE_CV.wait_timeout(g, std::time::Duration::from_millis(20));
        }
    }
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
    guard.get_window_long_ext(hwnd, index)
}
pub(super) extern "win64" fn user32_set_window_long_ptr_w(hwnd: u64, index: i32, value: u64) -> u64 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.set_window_long_ext(hwnd, index, value)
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
pub(super) extern "win64" fn user32_client_to_screen(hwnd: u64, pt: *mut PointLayout) -> i32 {
    if pt.is_null() {
        return 0;
    }
    let (ox, oy) = {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if g.registry.get(WindowHandle(hwnd)).is_some() {
            window_screen_origin(&g, hwnd)
        } else {
            drop(g);
            super::window_ipc::query_remote_window(hwnd)
                .map_or((0, 0), |r| (r.window_rect.left, r.window_rect.top))
        }
    };
    // SAFETY: `pt` non-null writable 8 byte (`POINT`).
    unsafe {
        let mut p = pt.read_unaligned();
        p.x = p.x.saturating_add(ox);
        p.y = p.y.saturating_add(oy);
        pt.write_unaligned(p);
    }
    1
}
pub(super) extern "win64" fn user32_screen_to_client(hwnd: u64, pt: *mut PointLayout) -> i32 {
    if pt.is_null() {
        return 0;
    }
    let (ox, oy) = {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if g.registry.get(WindowHandle(hwnd)).is_some() {
            window_screen_origin(&g, hwnd)
        } else {
            drop(g);
            super::window_ipc::query_remote_window(hwnd)
                .map_or((0, 0), |r| (r.window_rect.left, r.window_rect.top))
        }
    };
    // SAFETY: `pt` non-null writable 8 byte (`POINT`).
    unsafe {
        let mut p = pt.read_unaligned();
        p.x = p.x.saturating_sub(ox);
        p.y = p.y.saturating_sub(oy);
        pt.write_unaligned(p);
    }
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
    const SW_HIDE: i32 = 0;
    const SW_SHOWNOACTIVATE: i32 = 4;
    const SW_SHOWMINNOACTIVE: i32 = 7;
    const SW_SHOWNA: i32 = 8;
    let no_activate = matches!(cmd, SW_SHOWNOACTIVATE | SW_SHOWMINNOACTIVE | SW_SHOWNA);
    let info = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let is_msg_only = g.message_only_hwnds.contains(&hwnd);
        let is_child = g.child_hwnds.contains(&hwnd);
        let rec_info = g.registry.get(WindowHandle(hwnd)).map(|r| {
            (
                r.window_proc,
                r.style,
                r.ex_style,
                r.client_rect.right.saturating_sub(r.client_rect.left),
                r.client_rect.bottom.saturating_sub(r.client_rect.top),
            )
        });
        if let Some((wnd_proc, style, ex_style, w, h)) = rec_info {
            let was_visible = (style & WS_VISIBLE) != 0;
            let new_style = if cmd == SW_HIDE {
                style & !WS_VISIBLE
            } else {
                style | WS_VISIBLE
            };
            let _ = g
                .registry
                .set_window_long(WindowHandle(hwnd), -16, u64::from(new_style));
            super::window_ipc::publish_windows_snapshot(&g);
            if cmd == SW_HIDE {
                super::overlay_ipc::set_publisher_visible(&mut g, hwnd, false);
                unmap_software_window_in_state(&mut g, hwnd);
                if g.active_hwnd == hwnd || top_level_hwnd_of(&g, g.focus_hwnd) == hwnd {
                    let fallback = pick_primary_hwnd(&g);
                    if fallback != 0 && fallback != hwnd {
                        g.active_hwnd = fallback;
                        g.focus_hwnd = fallback;
                        let pt = g.cursor_pos;
                        let time = g.last_msg_time;
                        for (message, wp) in [(WM_ACTIVATEAPP, 1u64), (WM_ACTIVATE, 1u64), (WM_SETFOCUS, 0u64)] {
                            g.push_msg_for_hwnd(
                                fallback,
                                MsgLayout {
                                    hwnd: fallback,
                                    message,
                                    padding0: 0,
                                    w_param: wp,
                                    l_param: 0,
                                    time,
                                    pt,
                                    padding1: 0,
                                },
                            );
                        }
                    }
                }
            } else {
                super::overlay_ipc::set_publisher_visible(&mut g, hwnd, true);
                if !is_msg_only && !is_child {
                    if !should_skip_eager_toplevel(new_style, ex_style) {
                        let _ = ensure_wayland_window_for_hwnd(&mut g, hwnd);
                    }
                    if !no_activate {
                        g.active_hwnd = hwnd;
                        g.focus_hwnd = hwnd;
                    }
                }
                g.mark_needs_paint(hwnd);
            }
            Some((wnd_proc, was_visible, w, h))
        } else {
            None
        }
    };
    let Some((wnd_proc, was_visible, w, h)) = info else {
        return 0;
    };
    if wnd_proc != 0 {
        if cmd == SW_HIDE {
            if was_visible {
                let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SHOWWINDOW, 0, 0);
            }
        } else if !was_visible {
            if no_activate {
                let size_lp = i64::from(
                    ((u32::from_ne_bytes(h.max(0).to_ne_bytes()) & 0xFFFF) << 16)
                        | (u32::from_ne_bytes(w.max(0).to_ne_bytes()) & 0xFFFF),
                );
                let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SHOWWINDOW, 1, 0);
                let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SIZE, 0, size_lp);
            } else {
                deliver_window_activation_messages(wnd_proc, hwnd, w, h);
            }
        }
    }
    if cmd != SW_HIDE {
        present_software_window(hwnd);
    }
    i32::from(was_visible)
}
pub(super) extern "win64" fn user32_update_window(hwnd: u64) -> i32 {
    let wnd_proc = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let needs = g.window_meta.get(&hwnd).is_some_and(|m| m.needs_paint);
        if needs {
            g.clear_needs_paint(hwnd);
            g.registry.get(WindowHandle(hwnd)).map(|r| r.window_proc)
        } else {
            None
        }
    };
    if let Some(wp) = wnd_proc && wp != 0 {
        let _ = call_wndproc_unlocked(wp, hwnd, WM_PAINT, 0, 0);
    }
    1
}
pub(super) extern "win64" fn user32_validate_rect(hwnd: u64, _rect: *const RectLayout) -> i32 {
    state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear_needs_paint(hwnd);
    1
}
pub(super) extern "win64" fn user32_begin_paint(
    hwnd: u64,
    lp_paint: *mut PaintStructLayout,
) -> u64 {
    let rc_paint = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        g.clear_needs_paint(hwnd);
        g.registry
            .get(WindowHandle(hwnd))
            .map(|r| r.client_rect)
            .unwrap_or_default()
    };
    let hdc = user32_get_dc(hwnd);
    if !lp_paint.is_null() {
        let ps = PaintStructLayout {
            hdc,
            f_erase: 1,
            rc_paint,
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0u8; 32],
            _pad: 0,
        };
        // SAFETY: Pemanggil Win64 menjamin `lp_paint` writable 72 byte (`PAINTSTRUCT`).
        unsafe { lp_paint.write(ps) };
    }
    hdc
}
pub(super) extern "win64" fn user32_end_paint(
    hwnd: u64,
    lp_paint: *const PaintStructLayout,
) -> i32 {
    if !lp_paint.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `lp_paint` readable 72 byte (`PAINTSTRUCT`).
        let hdc = unsafe { (*lp_paint).hdc };
        if hdc != 0 {
            let _ = user32_release_dc(hwnd, hdc);
        }
    }
    std::thread_local! {
        static IN_CHILD_PAINT_CASCADE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }
    let children_to_paint: Vec<(u64, u64)> = IN_CHILD_PAINT_CASCADE.with(|in_cascade| {
        if in_cascade.get() {
            return Vec::new();
        }
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if g.vulkan_hwnds.contains(&hwnd)
            || g.child_hwnds.contains(&hwnd)
            || g.message_only_hwnds.contains(&hwnd)
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        for &ch in &g.child_hwnds {
            if g.window_meta.get(&ch).is_some_and(|m| m.parent == hwnd)
                && let Some(rec) = g.registry.get(WindowHandle(ch))
                && (rec.style & WS_VISIBLE) != 0
                && rec.window_proc != 0
            {
                out.push((ch, rec.window_proc));
            }
        }
        out
    });
    if !children_to_paint.is_empty() {
        IN_CHILD_PAINT_CASCADE.with(|flag| {
            flag.set(true);
            for (ch, wp) in children_to_paint {
                let _ = call_wndproc_unlocked(wp, ch, WM_PAINT, 0, 0);
            }
            flag.set(false);
        });
    }
    let in_cascade = IN_CHILD_PAINT_CASCADE.with(|f| f.get());
    if !in_cascade {
        present_software_window(hwnd);
    }
    1
}
pub(super) extern "win64" fn user32_redraw_window(
    hwnd: u64,
    _lprc_update: *const RectLayout,
    _hrgn_update: u64,
    flags: u32,
) -> i32 {
    const RDW_INVALIDATE: u32 = 0x0001;
    const RDW_VALIDATE: u32 = 0x0008;
    const RDW_UPDATENOW: u32 = 0x0100;
    if hwnd == 0 {
        return 1;
    }
    if (flags & RDW_INVALIDATE) != 0 {
        state_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_needs_paint(hwnd);
    } else if (flags & RDW_VALIDATE) != 0 {
        state_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_needs_paint(hwnd);
    }
    if (flags & RDW_UPDATENOW) != 0 {
        let _ = user32_update_window(hwnd);
    }
    1
}
pub(super) extern "win64" fn user32_is_window_visible(hwnd: u64) -> i32 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut cur = hwnd;
    for _ in 0..16 {
        let Some(rec) = g.registry.get(WindowHandle(cur)) else {
            if cur == hwnd {
                drop(g);
                return i32::from(
                    super::window_ipc::query_remote_window(hwnd).is_some_and(|r| r.visible),
                );
            }
            return 0;
        };
        if (rec.style & WS_VISIBLE) == 0 {
            return 0;
        }
        if (rec.style & WS_CHILD) == 0 {
            return 1;
        }
        let parent = g.window_meta.get(&cur).map_or(0, |m| m.parent);
        if parent == 0 || parent == cur {
            return 1;
        }
        cur = parent;
    }
    1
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
    if g.focus_hwnd != 0 && g.registry.is_window(WindowHandle(g.focus_hwnd)) {
        g.focus_hwnd
    } else {
        pick_primary_hwnd(&g)
    }
}
pub(super) extern "win64" fn user32_set_focus(hwnd: u64) -> u64 {
    let (prev, prev_wp, new_wp) = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let prev = g.focus_hwnd;
        g.focus_hwnd = hwnd;
        let pwp = if prev != 0 && prev != hwnd {
            g.registry.get(WindowHandle(prev)).map(|r| r.window_proc).unwrap_or(0)
        } else {
            0
        };
        let nwp = if hwnd != 0 && prev != hwnd {
            g.registry.get(WindowHandle(hwnd)).map(|r| r.window_proc).unwrap_or(0)
        } else {
            0
        };
        (prev, pwp, nwp)
    };
    if prev != hwnd {
        if prev != 0 && prev_wp != 0 {
            let _ = call_wndproc_unlocked(prev_wp, prev, WM_KILLFOCUS, hwnd, 0);
        }
        if hwnd != 0 && new_wp != 0 {
            let _ = call_wndproc_unlocked(new_wp, hwnd, WM_SETFOCUS, prev, 0);
        }
    }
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
    let (hdc, evicted_hdc) = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let hdc = g.next_dc_handle;
        g.next_dc_handle = g.next_dc_handle.checked_add(1).unwrap_or(DC_HANDLE_BASE);
        let evicted = if g.dc_windows.len() >= MAX_TRACKED_DCS {
            Some(g.dc_windows.remove(0).0)
        } else {
            None
        };
        g.dc_windows.push((hdc, target_hwnd));
        (hdc, evicted)
    };
    if let Some(old_hdc) = evicted_hdc {
        crate::win32::gdi32::delete_dc_clip(old_hdc);
    }
    hdc
}
pub(super) extern "win64" fn user32_release_dc(_hwnd: u64, hdc: u64) -> i32 {
    if hdc == 0 {
        return 0;
    }
    let removed = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = g.dc_windows.iter().rposition(|&(h, _)| h == hdc) {
            let _ = g.dc_windows.swap_remove(pos);
            true
        } else {
            false
        }
    };
    if removed {
        crate::win32::gdi32::delete_dc_clip(hdc);
    }
    1
}
pub(crate) fn release_dc_internal(hwnd: u64, hdc: u64) -> i32 {
    user32_release_dc(hwnd, hdc)
}
pub(super) extern "win64" fn user32_get_parent(hwnd: u64) -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.window_meta.get(&hwnd).map_or(0, |m| m.parent)
}
pub(super) extern "win64" fn user32_get_window_thread_process_id(hwnd: u64, pid_out: *mut u32) -> u32 {
    let local_tid = state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .owner_tid_for_hwnd(hwnd);
    if let Some(tid) = local_tid {
        let pid = linux_host::platform::syscall::sys_getpid();
        if !pid_out.is_null() {
            // SAFETY: `pid_out` writable 4 byte.
            unsafe { pid_out.write(pid) };
        }
        return tid;
    }
    if let Some(remote) = super::window_ipc::query_remote_window(hwnd) {
        if !pid_out.is_null() {
            // SAFETY: `pid_out` writable 4 byte.
            unsafe { pid_out.write(remote.pid) };
        }
        return remote.tid;
    }
    let pid = linux_host::platform::syscall::sys_getpid();
    if !pid_out.is_null() {
        // SAFETY: `pid_out` writable 4 byte.
        unsafe { pid_out.write(pid) };
    }
    linux_host::platform::syscall::sys_gettid()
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
