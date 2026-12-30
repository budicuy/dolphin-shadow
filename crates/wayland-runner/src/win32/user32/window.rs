// Copyright (c) budicuy by dolphin developer 2026
//! Registrasi kelas, pembuatan/penghancuran jendela, monitor, `SetWindowPos`, dan `SystemParametersInfoW`.

use super::*;

use core::sync::atomic::Ordering;

use smallvec::SmallVec;
use windows_runtime::input::window_types::{
    RectLayout, WindowClassRecord, WindowHandle,
};
use windows_runtime::Win32Error;


use crate::backend::wayland::WaylandConnection;


pub(super) extern "win64" fn user32_register_class_ex_w(wc_ptr: *const WndClassExWLayout) -> u16 {
    if wc_ptr.is_null() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "RegisterClassExW", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `wc_ptr` valid dan readable sepanjang 80 byte.
    let wc = unsafe { &*wc_ptr };
    let class_name = read_wide_cstr(wc.class_name, 128);
    if class_name.is_empty() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "RegisterClassExW", 0);
        return 0;
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let atom = guard.registry.register_class(WindowClassRecord {
        class_name,
        window_proc: wc.wnd_proc,
        instance: wc.instance,
        style: wc.style,
        cls_extra: wc.cls_extra,
        wnd_extra: wc.wnd_extra,
    });
    linux_host::trace_named_call("user32.dll", "RegisterClassExW", u64::from(atom));
    atom
}

/// user32_get_class_info_ex_w - Mengembalikan metadata `WNDCLASSEXW` kelas terdaftar lewat atom atau nama.
///
/// # Parameters
/// - `_instance`: Handle modul `HINSTANCE` (diabaikan untuk kelas lokal/global).
/// - `class_name_ptr`: Atom 16-bit (`addr <= 0xFFFF`) atau pointer string UTF-16LE.
/// - `out_ptr`: Pointer struct `WNDCLASSEXW` (80 byte) tujuan.
///
/// # Returns
/// `1` jika kelas ditemukan dan ditulis ke `out_ptr`, selain itu `0` dengan `ERROR_CLASS_DOES_NOT_EXIST`.
pub(crate) extern "win64" fn user32_get_class_info_ex_w(
    _instance: u64,
    class_name_ptr: *const u16,
    out_ptr: *mut WndClassExWLayout,
) -> i32 {
    const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;
    if class_name_ptr.is_null() || out_ptr.is_null() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "GetClassInfoExW", 0);
        return 0;
    }
    let addr = class_name_ptr.addr();
    let found = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let rec_opt = if addr <= 0xFFFF {
            let atom = u16::try_from(addr).unwrap_or(0);
            guard.registry.find_class_by_atom(atom)
        } else {
            let name = read_wide_cstr(class_name_ptr, 128);
            if name.is_empty() {
                None
            } else {
                guard.registry.find_class(&name)
            }
        };
        rec_opt.cloned()
    };
    let Some(rec) = found else {
        linux_host::set_last_error_code(ERROR_CLASS_DOES_NOT_EXIST);
        linux_host::trace_named_call("user32.dll", "GetClassInfoExW", 0);
        return 0;
    };
    let out = WndClassExWLayout {
        cb_size: 80,
        style: rec.style,
        wnd_proc: rec.window_proc,
        cls_extra: rec.cls_extra,
        wnd_extra: rec.wnd_extra,
        instance: rec.instance,
        icon: 0,
        cursor: 0,
        background: 0,
        menu_name: core::ptr::null(),
        class_name: class_name_ptr,
        icon_sm: 0,
    };
    // SAFETY: Pemanggil Win64 menjamin `out_ptr` non-null writable 80 byte (`WNDCLASSEXW`).
    unsafe { out_ptr.write(out) };
    linux_host::trace_named_call("user32.dll", "GetClassInfoExW", 1);
    1
}

pub(super) extern "win64" fn user32_create_window_ex_w(
    ex_style: u32,
    class_name_ptr: *const u16,
    window_name_ptr: *const u16,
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
    let class_name = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(atom) = is_atom_ptr(class_name_ptr) {
            match guard.registry.find_class_by_atom(atom) {
                Some(rec) => rec.class_name.clone(),
                None => SmallVec::new(),
            }
        } else {
            read_wide_cstr(class_name_ptr, 128)
        }
    };
    if class_name.is_empty() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "CreateWindowExW", 0);
        return 0;
    }
    let title = read_wide_cstr(window_name_ptr, 128);
    let title_utf8 = wide_to_utf8_string(&title);
    let is_message_only = parent == HWND_MESSAGE;
    let is_child = (style & WS_CHILD) != 0 && parent != 0;
    let is_hidden = (style & WS_VISIBLE) == 0;
    let is_tiny = width > 0 && height > 0 && width <= 1 && height <= 1;
    let skip_wayland = is_message_only || is_child || is_hidden || is_tiny;
    let w = if width > 0 { width } else { 1280 };
    let h = if height > 0 { height } else { 720 };
    let left = if x == i32::MIN { 0 } else { x };
    let top = if y == i32::MIN { 0 } else { y };

    let created_info = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cls) = guard.registry.find_class(&class_name) {
            let wnd_proc = cls.window_proc;
            let win_rect = RectLayout {
                left,
                top,
                right: left.saturating_add(w),
                bottom: top.saturating_add(h),
            };
            let client_rect = RectLayout {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            if skip_wayland {
                let created = guard.registry.create_window(
                    &class_name,
                    &title,
                    style,
                    ex_style,
                    win_rect,
                    client_rect,
                    instance,
                    0,
                );
                if let Some(hwnd) = created {
                    let creator_tid = linux_host::platform::syscall::sys_gettid();
                    guard.hwnd_owner_tids.push((hwnd.0, creator_tid));
                    let _ = guard.queue_for_tid_mut(creator_tid);
                    if is_message_only {
                        guard.message_only_hwnds.push(hwnd.0);
                    }
                    if is_child {
                        guard.child_hwnds.push(hwnd.0);
                    }
                    Some((hwnd.0, wnd_proc))
                } else {
                    None
                }
            } else {
                let wl_result = ensure_wayland(&mut guard)
                    .and_then(|conn| conn.create_window(&title_utf8, w, h));
                match wl_result {
                    Ok(wl_win) => {
                        let native_id = NEXT_NATIVE_ID.fetch_add(1, Ordering::Relaxed);
                        let created = guard.registry.create_window(
                            &class_name,
                            &title,
                            style,
                            ex_style,
                            win_rect,
                            client_rect,
                            instance,
                            native_id,
                        );
                        if let Some(hwnd) = created {
                            let creator_tid = linux_host::platform::syscall::sys_gettid();
                            guard.hwnd_owner_tids.push((hwnd.0, creator_tid));
                            let _ = guard.queue_for_tid_mut(creator_tid);
                            guard.windows.push((native_id, wl_win));
                            guard.active_hwnd = hwnd.0;
                            guard.focus_hwnd = hwnd.0;
                            Some((hwnd.0, wnd_proc))
                        } else {
                            if let Some(conn) = guard.wayland.as_mut() {
                                let _ = conn.dispatch_pending();
                                conn.destroy_window(wl_win);
                            }
                            None
                        }
                    }
                    Err(err) => {
                        eprintln!("user32: failed to create Wayland window: {err}");
                        None
                    }
                }
            }
        } else {
            None
        }
    };

    let Some((hwnd, wnd_proc)) = created_info else {
        linux_host::trace_named_call("user32.dll", "CreateWindowExW", 0);
        return 0;
    };
    if !skip_wayland {
        pump_wayland_events();
    }
    if wnd_proc != 0 {
        let cs = CreateStructWLayout {
            lp_create_params: u64::try_from(param.addr()).unwrap_or(0),
            h_instance: instance,
            h_menu: menu,
            hwnd_parent: parent,
            cy: h,
            cx: w,
            y: top,
            x: left,
            style: i32::from_ne_bytes(style.to_ne_bytes()),
            padding0: 0,
            lpsz_name: u64::try_from(window_name_ptr.addr()).unwrap_or(0),
            lpsz_class: u64::try_from(class_name_ptr.addr()).unwrap_or(0),
            dw_ex_style: ex_style,
            padding1: 0,
        };
        let cs_lp = i64::from_ne_bytes(
            u64::try_from(core::ptr::from_ref(&cs).addr())
                .unwrap_or(0)
                .to_ne_bytes(),
        );
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_NCCREATE, 0, cs_lp);
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_CREATE, 0, cs_lp);
        if !skip_wayland && (style & WS_VISIBLE) != 0 {
            deliver_window_activation_messages(wnd_proc, hwnd, w, h);
        }
    }
    linux_host::trace_named_call("user32.dll", "CreateWindowExW", hwnd);
    hwnd
}

pub(super) fn deliver_window_activation_messages(wnd_proc: u64, hwnd: u64, w: i32, h: i32) {
    if wnd_proc == 0 {
        return;
    }
    let size_lp = i64::from(
        ((u32::from_ne_bytes(h.max(0).to_ne_bytes()) & 0xFFFF) << 16)
            | (u32::from_ne_bytes(w.max(0).to_ne_bytes()) & 0xFFFF),
    );
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SHOWWINDOW, 1, 0);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SIZE, 0, size_lp);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_ACTIVATEAPP, 1, 0);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_ACTIVATE, 1, 0);
    let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SETFOCUS, 0, 0);
}

pub(super) extern "win64" fn user32_def_window_proc_w(
    _hwnd: u64,
    msg: u32,
    _wparam: u64,
    _lparam: i64,
) -> i64 {
    let ret = i64::from(msg == WM_NCCREATE);
    linux_host::trace_named_call("user32.dll", "DefWindowProcW", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) extern "win64" fn user32_destroy_window(hwnd: u64) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    release_pointer_lock_for_hwnd(&mut guard, hwnd);
    guard.dev_notifications.retain(|&(_, h, _, _)| h != hwnd);
    guard.child_hwnds.retain(|&h| h != hwnd);
    let Some(native_id) = guard.registry.destroy_window(WindowHandle(hwnd)) else {
        linux_host::trace_named_call("user32.dll", "DestroyWindow", 0);
        return 0;
    };
    if let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id) {
        let (_, wl_win) = guard.windows.swap_remove(pos);
        if let Some(conn) = guard.wayland.as_mut() {
            conn.destroy_window(wl_win);
        }
    }
    if guard.active_hwnd == hwnd {
        guard.active_hwnd = 0;
    }
    if guard.focus_hwnd == hwnd {
        guard.focus_hwnd = 0;
    }
    if guard.capture_hwnd == hwnd {
        guard.capture_hwnd = 0;
    }
    guard.message_only_hwnds.retain(|&h| h != hwnd);
    guard.dc_windows.retain(|&(_, h)| h != hwnd);
    guard.hwnd_owner_tids.retain(|&(h, _)| h != hwnd);
    guard.timers.retain(|t| t.hwnd != hwnd);
    linux_host::trace_named_call("user32.dll", "DestroyWindow", 1);
    1
}

pub(super) extern "win64" fn user32_display_config_get_device_info(_header: *mut u8) -> u32 {
    // ERROR_NOT_SUPPORTED = 50.
    linux_host::trace_named_call("user32.dll", "DisplayConfigGetDeviceInfo", 50);
    50
}

pub(super) extern "win64" fn user32_enum_display_monitors(
    _hdc: u64,
    _clip: *const RectLayout,
    enum_proc: Option<extern "win64" fn(u64, u64, *mut RectLayout, i64) -> i32>,
    data: i64,
) -> i32 {
    let Some(callback) = enum_proc else {
        linux_host::trace_named_call("user32.dll", "EnumDisplayMonitors", 0);
        return 0;
    };
    let (w, h) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .wayland
            .as_ref()
            .map_or((1920, 1080), WaylandConnection::output_dimensions)
    };
    let mut rect = RectLayout {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    let _ = callback(PRIMARY_MONITOR_HANDLE, 0, &mut rect, data);
    linux_host::trace_named_call("user32.dll", "EnumDisplayMonitors", 1);
    1
}

pub(crate) extern "win64" fn user32_enum_display_settings_w(
    _device_name: *const u16,
    mode_num: u32,
    dev_mode_out: *mut DevModeWLayout,
) -> i32 {
    if mode_num != 0 && mode_num != u32::MAX && mode_num != u32::MAX - 1 {
        return 0;
    }
    if dev_mode_out.is_null() {
        linux_host::trace_named_call("user32.dll", "EnumDisplaySettingsW", 0);
        return 0;
    }
    let (w, h) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .wayland
            .as_ref()
            .map_or((1920, 1080), WaylandConnection::output_dimensions)
    };
    // SAFETY: Pemanggil Win64 menjamin `dev_mode_out` writable sepanjang `sizeof(DEVMODEW)`.
    unsafe {
        let dm = &mut *dev_mode_out;
        dm.dm_size = u16::try_from(core::mem::size_of::<DevModeWLayout>()).unwrap_or(220);
        dm.dm_fields = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
        dm.dm_bits_per_pel = 32;
        dm.dm_pels_width = u32::try_from(w.max(1)).unwrap_or(1920);
        dm.dm_pels_height = u32::try_from(h.max(1)).unwrap_or(1080);
        dm.dm_display_frequency = 60;
    }
    linux_host::trace_named_call("user32.dll", "EnumDisplaySettingsW", 1);
    1
}

/// user32_enum_display_settings_a - Mengisi `DEVMODEA` (156 byte) dengan dimensi layar Wayland saat ini.
pub(crate) extern "win64" fn user32_enum_display_settings_a(
    _device_name: *const u8,
    mode_num: u32,
    dev_mode_out: *mut DevModeALayout,
) -> i32 {
    if mode_num != 0 && mode_num != u32::MAX && mode_num != u32::MAX - 1 {
        return 0;
    }
    if dev_mode_out.is_null() {
        linux_host::trace_named_call("user32.dll", "EnumDisplaySettingsA", 0);
        return 0;
    }
    let (w, h) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .wayland
            .as_ref()
            .map_or((1920, 1080), WaylandConnection::output_dimensions)
    };
    // SAFETY: Pemanggil Win64 menjamin `dev_mode_out` writable sepanjang `sizeof(DEVMODEA)` (156 byte).
    unsafe {
        let dm = &mut *dev_mode_out;
        dm.dm_size = u16::try_from(core::mem::size_of::<DevModeALayout>()).unwrap_or(156);
        dm.dm_fields = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
        dm.dm_bits_per_pel = 32;
        dm.dm_pels_width = u32::try_from(w.max(1)).unwrap_or(1920);
        dm.dm_pels_height = u32::try_from(h.max(1)).unwrap_or(1080);
        dm.dm_display_frequency = 60;
    }
    linux_host::trace_named_call("user32.dll", "EnumDisplaySettingsA", 1);
    1
}

pub(super) extern "win64" fn user32_get_client_rect(hwnd: u64, rect_out: *mut RectLayout) -> i32 {
    if rect_out.is_null() {
        linux_host::trace_named_call("user32.dll", "GetClientRect", 0);
        return 0;
    }
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = guard.registry.get(WindowHandle(hwnd)) else {
        linux_host::trace_named_call("user32.dll", "GetClientRect", 0);
        return 0;
    };
    // SAFETY: Pemanggil menjamin `rect_out` non-null dan writable 16 byte.
    unsafe { rect_out.write(rec.client_rect) };
    linux_host::trace_named_call("user32.dll", "GetClientRect", 1);
    1
}

pub(super) extern "win64" fn user32_get_display_config_buffer_sizes(
    _flags: u32,
    num_path_out: *mut u32,
    num_mode_out: *mut u32,
) -> u32 {
    if num_path_out.is_null() || num_mode_out.is_null() {
        linux_host::trace_named_call(
            "user32.dll",
            "GetDisplayConfigBufferSizes",
            u64::from(Win32Error::ERROR_INVALID_PARAMETER.0),
        );
        return Win32Error::ERROR_INVALID_PARAMETER.0;
    }
    // SAFETY: Kedua pointer sudah diperiksa non-null.
    unsafe {
        num_path_out.write(0);
        num_mode_out.write(0);
    }
    linux_host::trace_named_call(
        "user32.dll",
        "GetDisplayConfigBufferSizes",
        u64::from(ERROR_SUCCESS),
    );
    ERROR_SUCCESS
}

pub(super) extern "win64" fn user32_get_foreground_window() -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let hwnd = if guard.active_hwnd != 0 && guard.registry.is_window(WindowHandle(guard.active_hwnd))
    {
        guard.active_hwnd
    } else if guard.focus_hwnd != 0 && guard.registry.is_window(WindowHandle(guard.focus_hwnd)) {
        guard.focus_hwnd
    } else {
        guard.registry.foreground_window().map_or(0, |h| h.0)
    };
    linux_host::trace_named_call("user32.dll", "GetForegroundWindow", hwnd);
    hwnd
}

pub(super) extern "win64" fn user32_get_menu(_hwnd: u64) -> u64 {
    linux_host::trace_named_call("user32.dll", "GetMenu", 0);
    0
}

pub(super) extern "win64" fn user32_get_monitor_info_w(
    monitor: u64,
    info_out: *mut MonitorInfoLayout,
) -> i32 {
    if info_out.is_null() || monitor == 0 {
        linux_host::trace_named_call("user32.dll", "GetMonitorInfoW", 0);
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
    // SAFETY: Pemanggil menjamin `info_out` non-null dan readable minimal 4 byte `cb_size`.
    let cb_size = unsafe { (*info_out).cb_size };
    if cb_size < 40 {
        linux_host::trace_named_call("user32.dll", "GetMonitorInfoW", 0);
        return 0;
    }
    // SAFETY: `cb_size >= 40` diverifikasi sebelum menulis `MonitorInfoLayout` (40 byte).
    unsafe {
        let info = &mut *info_out;
        info.rc_monitor = rect;
        info.rc_work = rect;
        info.dw_flags = MONITORINFOF_PRIMARY;
        if cb_size >= MONITORINFOEXW_SIZE {
            // `MONITORINFOEXW.szDevice[32]` berada tepat di byte offset 40 (`\\.\DISPLAY1\0`).
            let sz_device = info_out.cast::<u8>().add(40).cast::<u16>();
            core::ptr::write_bytes(sz_device, 0, 32);
            for (idx, unit) in r"\\.\DISPLAY1".encode_utf16().enumerate() {
                sz_device.add(idx).write_unaligned(unit);
            }
        }
    }
    linux_host::trace_named_call("user32.dll", "GetMonitorInfoW", 1);
    1
}

pub(super) extern "win64" fn user32_get_window_long_ptr_a(hwnd: u64, index: i32) -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = guard
        .registry
        .get_window_long(WindowHandle(hwnd), index)
        .unwrap_or(0);
    linux_host::trace_named_call("user32.dll", "GetWindowLongPtrA", val);
    val
}

pub(super) extern "win64" fn user32_get_window_long_w(hwnd: u64, index: i32) -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = guard
        .registry
        .get_window_long(WindowHandle(hwnd), index)
        .unwrap_or(0);
    let truncated = u32::try_from(val & 0xFFFF_FFFF).unwrap_or(0);
    linux_host::trace_named_call("user32.dll", "GetWindowLongW", u64::from(truncated));
    i32::from_ne_bytes(truncated.to_ne_bytes())
}

pub(super) extern "win64" fn user32_get_window_rect(hwnd: u64, rect_out: *mut RectLayout) -> i32 {
    if rect_out.is_null() {
        linux_host::trace_named_call("user32.dll", "GetWindowRect", 0);
        return 0;
    }
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = guard.registry.get(WindowHandle(hwnd)) else {
        linux_host::trace_named_call("user32.dll", "GetWindowRect", 0);
        return 0;
    };
    // SAFETY: Pemanggil menjamin `rect_out` non-null dan writable 16 byte.
    unsafe { rect_out.write(rec.window_rect) };
    linux_host::trace_named_call("user32.dll", "GetWindowRect", 1);
    1
}

pub(super) extern "win64" fn user32_is_window(hwnd: u64) -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let alive = i32::from(guard.registry.is_window(WindowHandle(hwnd)));
    linux_host::trace_named_call("user32.dll", "IsWindow", u64::from(alive != 0));
    alive
}

pub(super) extern "win64" fn user32_monitor_from_point(_pt_packed: u64, _flags: u32) -> u64 {
    linux_host::trace_named_call("user32.dll", "MonitorFromPoint", PRIMARY_MONITOR_HANDLE);
    PRIMARY_MONITOR_HANDLE
}

pub(super) extern "win64" fn user32_move_window(
    hwnd: u64,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    _repaint: i32,
) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if !guard
        .registry
        .set_window_rect(WindowHandle(hwnd), x, y, width, height)
    {
        linux_host::trace_named_call("user32.dll", "MoveWindow", 0);
        return 0;
    }
    if let Some(native_id) = guard.registry.get(WindowHandle(hwnd)).map(|r| r.native_handle)
        && let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id)
    {
        let mut wl_win = guard.windows.swap_remove(pos);
        if let Some(conn) = guard.wayland.as_ref() {
            conn.resize_window(&mut wl_win.1, width, height);
        }
        guard.windows.push(wl_win);
    }
    linux_host::trace_named_call("user32.dll", "MoveWindow", 1);
    1
}

pub(super) extern "win64" fn user32_offset_rect(rect: *mut RectLayout, dx: i32, dy: i32) -> i32 {
    if rect.is_null() {
        linux_host::trace_named_call("user32.dll", "OffsetRect", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `rect` non-null dan writable 16 byte.
    unsafe { (*rect).offset_rect(dx, dy) };
    linux_host::trace_named_call("user32.dll", "OffsetRect", 1);
    1
}

pub(super) extern "win64" fn user32_query_display_config(
    _flags: u32,
    path_count: *mut u32,
    _paths: *mut u8,
    mode_count: *mut u32,
    _modes: *mut u8,
    _topology_id: *mut u32,
) -> u32 {
    if !path_count.is_null() {
        // SAFETY: Pointer diperiksa non-null.
        unsafe { path_count.write(0) };
    }
    if !mode_count.is_null() {
        // SAFETY: Pointer diperiksa non-null.
        unsafe { mode_count.write(0) };
    }
    linux_host::trace_named_call("user32.dll", "QueryDisplayConfig", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

pub(super) extern "win64" fn user32_set_rect(
    rect: *mut RectLayout,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    if rect.is_null() {
        linux_host::trace_named_call("user32.dll", "SetRect", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `rect` non-null dan writable 16 byte.
    unsafe { (*rect).set_rect(left, top, right, bottom) };
    linux_host::trace_named_call("user32.dll", "SetRect", 1);
    1
}

pub(super) extern "win64" fn user32_set_window_long_w(hwnd: u64, index: i32, new_long: i32) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = u64::from(u32::from_ne_bytes(new_long.to_ne_bytes()));
    let old = guard
        .registry
        .set_window_long(WindowHandle(hwnd), index, val)
        .unwrap_or(0);
    let truncated = u32::try_from(old & 0xFFFF_FFFF).unwrap_or(0);
    linux_host::trace_named_call("user32.dll", "SetWindowLongW", u64::from(truncated));
    i32::from_ne_bytes(truncated.to_ne_bytes())
}

pub(super) extern "win64" fn user32_set_window_pos(
    hwnd: u64,
    _insert_after: u64,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> i32 {
    let (wnd_proc, resized, next_w, next_h) = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard.registry.get(WindowHandle(hwnd)) else {
            linux_host::trace_named_call("user32.dll", "SetWindowPos", 0);
            return 0;
        };
        let wnd_proc = rec.window_proc;
        let next_x = if (flags & SWP_NOMOVE) != 0 {
            rec.window_rect.left
        } else {
            x
        };
        let next_y = if (flags & SWP_NOMOVE) != 0 {
            rec.window_rect.top
        } else {
            y
        };
        let next_w = if (flags & SWP_NOSIZE) != 0 {
            rec.client_rect.right.saturating_sub(rec.client_rect.left)
        } else {
            cx
        };
        let next_h = if (flags & SWP_NOSIZE) != 0 {
            rec.client_rect.bottom.saturating_sub(rec.client_rect.top)
        } else {
            cy
        };
        let native_id = rec.native_handle;
        let _ = guard
            .registry
            .set_window_rect(WindowHandle(hwnd), next_x, next_y, next_w, next_h);
        if (flags & SWP_NOSIZE) == 0
            && let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id)
        {
            let mut wl_win = guard.windows.swap_remove(pos);
            if let Some(conn) = guard.wayland.as_ref() {
                conn.resize_window(&mut wl_win.1, next_w, next_h);
            }
            guard.windows.push(wl_win);
        }
        (wnd_proc, (flags & SWP_NOSIZE) == 0, next_w, next_h)
    };
    if resized && wnd_proc != 0 {
        let size_lp = i64::from(
            ((u32::from_ne_bytes(next_h.max(0).to_ne_bytes()) & 0xFFFF) << 16)
                | (u32::from_ne_bytes(next_w.max(0).to_ne_bytes()) & 0xFFFF),
        );
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SIZE, 0, size_lp);
    }
    linux_host::trace_named_call("user32.dll", "SetWindowPos", 1);
    1
}

/// resolve_user32_symbol - Resolver modul builtin `user32.dll` (25 simbol DXVK).
///
/// # Parameters
/// - `lookup`: Lookup nama atau ordinal simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol termasuk 25 simbol `user32.dll` Wave 2B.
pub(super) extern "win64" fn user32_system_parameters_info_w(
    ui_action: u32,
    ui_param: u32,
    pv_param: *mut u8,
    _f_win_ini: u32,
) -> i32 {
    const SPI_GETNONCLIENTMETRICS: u32 = 0x0029;
    const SPI_GETFONTSMOOTHING: u32 = 0x004A;
    const SPI_GETFONTSMOOTHINGTYPE: u32 = 0x200A;
    const SPI_GETFONTSMOOTHINGCONTRAST: u32 = 0x200C;
    const SPI_GETFONTSMOOTHINGORIENTATION: u32 = 0x2012;
    const FE_FONTSMOOTHINGSTANDARD: u32 = 0x0001;
    const FE_FONTSMOOTHINGORIENTATIONRGB: u32 = 0x0001;
    const NCM_SIZE: usize = 504;
    match ui_action {
        SPI_GETFONTSMOOTHING | SPI_GETFONTSMOOTHINGTYPE | SPI_GETFONTSMOOTHINGCONTRAST | SPI_GETFONTSMOOTHINGORIENTATION => {
            if pv_param.is_null() {
                return 0;
            }
            let val = match ui_action {
                SPI_GETFONTSMOOTHING => 1u32,
                SPI_GETFONTSMOOTHINGTYPE => FE_FONTSMOOTHINGSTANDARD,
                SPI_GETFONTSMOOTHINGCONTRAST => 1200u32,
                _ => FE_FONTSMOOTHINGORIENTATIONRGB,
            };
            // SAFETY: Pemanggil Win64 menjamin `pv_param` writable 4 byte (`BOOL`/`UINT`) bila non-null.
            unsafe { pv_param.cast::<u32>().write_unaligned(val) };
            return 1;
        }
        _ => {}
    }
    if ui_action == SPI_GETNONCLIENTMETRICS && !pv_param.is_null() {
        let cap = usize::try_from(ui_param).unwrap_or(0);
        if cap >= 500 {
            let write_len = cap.min(NCM_SIZE);
            // SAFETY: Pemanggil Win64 menjamin `pv_param` writable sepanjang `ui_param`.
            unsafe { core::ptr::write_bytes(pv_param, 0, write_len) };
            let mut lf = [0u8; 92];
            lf[0..4].copy_from_slice(&(-12i32).to_le_bytes());
            lf[16..20].copy_from_slice(&400i32.to_le_bytes());
            for (i, ch) in "DejaVu Sans\0".encode_utf16().enumerate() {
                let off = 28 + i * 2;
                lf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
            }
            // SAFETY: `write_len >= 500` menjamin semua field berikut berada dalam buffer.
            unsafe {
                pv_param.cast::<u32>().write_unaligned(u32::try_from(write_len).unwrap_or(500));
                pv_param.add(4).cast::<i32>().write_unaligned(1); // iBorderWidth
                pv_param.add(8).cast::<i32>().write_unaligned(17); // iScrollWidth
                pv_param.add(12).cast::<i32>().write_unaligned(17); // iScrollHeight
                pv_param.add(16).cast::<i32>().write_unaligned(36); // iCaptionWidth
                pv_param.add(20).cast::<i32>().write_unaligned(22); // iCaptionHeight
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(24), 92);
                pv_param.add(116).cast::<i32>().write_unaligned(22); // iSmCaptionWidth
                pv_param.add(120).cast::<i32>().write_unaligned(22); // iSmCaptionHeight
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(124), 92);
                pv_param.add(216).cast::<i32>().write_unaligned(19); // iMenuWidth
                pv_param.add(220).cast::<i32>().write_unaligned(19); // iMenuHeight
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(224), 92);
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(316), 92);
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(408), 92);
                if write_len >= NCM_SIZE {
                    pv_param.add(500).cast::<i32>().write_unaligned(4); // iPaddedBorderWidth
                }
            }
        }
    }
    1
}

pub(super) extern "win64" fn user32_get_class_name_w(hwnd: u64, buf: *mut u16, max_count: i32) -> i32 {
    if hwnd == 0 || buf.is_null() || max_count <= 0 {
        return 0;
    }
    let name = {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        g.registry.get(WindowHandle(hwnd)).map(|r| r.class_name.clone())
    };
    let Some(name) = name else {
        return 0;
    };
    let cap = usize::try_from(max_count).unwrap_or(0).saturating_sub(1);
    let copy_len = name.len().min(cap);
    // SAFETY: `buf` non-null dan pemanggil menjamin kapasitas minimal `max_count` elemen `u16`.
    unsafe {
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(name.as_ptr(), buf, copy_len);
        }
        buf.add(copy_len).write(0);
    }
    i32::try_from(copy_len).unwrap_or(0)
}

pub(super) extern "win64" fn user32_get_class_name_a(hwnd: u64, buf: *mut u8, max_count: i32) -> i32 {
    if hwnd == 0 || buf.is_null() || max_count <= 0 {
        return 0;
    }
    let name = {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        g.registry.get(WindowHandle(hwnd)).map(|r| r.class_name.clone())
    };
    let Some(name) = name else {
        return 0;
    };
    let utf8 = String::from_utf16_lossy(&name);
    let bytes = utf8.as_bytes();
    let cap = usize::try_from(max_count).unwrap_or(0).saturating_sub(1);
    let copy_len = bytes.len().min(cap);
    // SAFETY: `buf` non-null dan pemanggil menjamin kapasitas minimal `max_count` byte.
    unsafe {
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, copy_len);
        }
        buf.add(copy_len).write(0);
    }
    i32::try_from(copy_len).unwrap_or(0)
}

pub(super) extern "win64" fn user32_enum_thread_windows(
    _thread_id: u32,
    callback: Option<extern "win64" fn(u64, i64) -> i32>,
    l_param: i64,
) -> i32 {
    let Some(cb) = callback else {
        return 0;
    };
    let mut hwnds = SmallVec::<[u64; 4]>::new();
    {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        for candidate in [
            g.active_hwnd,
            g.focus_hwnd,
            g.registry.foreground_window().map(|h| h.0).unwrap_or(0),
        ] {
            if candidate != 0 && !hwnds.contains(&candidate) {
                hwnds.push(candidate);
            }
        }
    }
    for hwnd in hwnds {
        if cb(hwnd, l_param) == 0 {
            return 0;
        }
    }
    1
}

