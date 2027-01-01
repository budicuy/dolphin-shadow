// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem Display/Monitor, `EnumDisplayDevices`, `GetWindowPlacement`, `SystemParametersInfoW`,
//! dan utilitas kelas/enumerasi jendela `user32.dll`.

use smallvec::SmallVec;
use windows_runtime::input::window_types::{PointLayout, RectLayout, WindowHandle};

use crate::backend::wayland::WaylandConnection;

use super::*;

pub(super) extern "win64" fn user32_display_config_get_device_info(_header: *mut u8) -> u32 {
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

pub(super) extern "win64" fn user32_monitor_from_window(_hwnd: u64, _flags: u32) -> u64 {
    PRIMARY_MONITOR_HANDLE
}

pub(super) extern "win64" fn user32_monitor_from_rect(_rect: *const RectLayout, _flags: u32) -> u64 {
    PRIMARY_MONITOR_HANDLE
}

pub(super) extern "win64" fn user32_get_monitor_info_a(
    monitor: u64,
    info: *mut MonitorInfoLayout,
) -> i32 {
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

pub(super) extern "win64" fn user32_system_parameters_info_w(
    ui_action: u32,
    ui_param: u32,
    pv_param: *mut u8,
    _f_win_ini: u32,
) -> i32 {
    const SPI_GETICONTITLELOGFONT: u32 = 0x001F;
    const SPI_GETNONCLIENTMETRICS: u32 = 0x0029;
    const SPI_GETWORKAREA: u32 = 0x0030;
    const SPI_GETFONTSMOOTHING: u32 = 0x004A;
    const SPI_GETWHEELSCROLLLINES: u32 = 0x0068;
    const SPI_GETWHEELSCROLLCHARS: u32 = 0x006C;
    const SPI_GETSCREENSAVEACTIVE: u32 = 0x0010;
    const SPI_GETDRAGFULLWINDOWS: u32 = 0x0026;
    const SPI_GETFONTSMOOTHINGTYPE: u32 = 0x200A;
    const SPI_GETFONTSMOOTHINGCONTRAST: u32 = 0x200C;
    const SPI_GETFONTSMOOTHINGORIENTATION: u32 = 0x2012;
    const FE_FONTSMOOTHINGSTANDARD: u32 = 0x0001;
    const FE_FONTSMOOTHINGORIENTATIONRGB: u32 = 0x0001;
    const NCM_SIZE: usize = 504;
    match ui_action {
        SPI_GETICONTITLELOGFONT => {
            if pv_param.is_null() {
                return 0;
            }
            let cap = if ui_param == 0 {
                92usize
            } else {
                usize::try_from(ui_param).unwrap_or(92)
            };
            let write_len = cap.min(92);
            let mut lf = [0u8; 92];
            lf[0..4].copy_from_slice(&(-12i32).to_le_bytes());
            lf[16..20].copy_from_slice(&400i32.to_le_bytes());
            for (i, ch) in "Segoe UI\0".encode_utf16().enumerate() {
                let off = 28 + i * 2;
                lf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
            }
            // SAFETY: `pv_param` non-null dan writable hingga `write_len` byte (`LOGFONTW`).
            unsafe { core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param, write_len) };
            return 1;
        }
        SPI_GETWORKAREA => {
            if pv_param.is_null() {
                return 0;
            }
            let (w, h) = primary_output_dimensions();
            let rect = RectLayout {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            // SAFETY: Pemanggil Win64 menjamin `pv_param` writable 16 byte (`RECT`) bila non-null.
            unsafe { pv_param.cast::<RectLayout>().write_unaligned(rect) };
            return 1;
        }
        0x0032 | 0x0034 | 0x003A => {
            if !pv_param.is_null() && ui_param >= 8 {
                let sz = usize::try_from(ui_param).unwrap_or(8).min(64);
                // SAFETY: `pv_param` writable sepanjang `sz`.
                unsafe {
                    core::ptr::write_bytes(pv_param, 0, sz);
                    pv_param.cast::<u32>().write_unaligned(ui_param);
                }
            }
            return 1;
        }
        0x0033 | 0x0035 | 0x003B => return 1,
        SPI_GETFONTSMOOTHING
        | SPI_GETFONTSMOOTHINGTYPE
        | SPI_GETFONTSMOOTHINGCONTRAST
        | SPI_GETFONTSMOOTHINGORIENTATION
        | SPI_GETWHEELSCROLLLINES
        | SPI_GETWHEELSCROLLCHARS
        | SPI_GETSCREENSAVEACTIVE
        | SPI_GETDRAGFULLWINDOWS => {
            if pv_param.is_null() {
                return 0;
            }
            let val = match ui_action {
                SPI_GETFONTSMOOTHING | SPI_GETDRAGFULLWINDOWS => 1u32,
                SPI_GETFONTSMOOTHINGTYPE => FE_FONTSMOOTHINGSTANDARD,
                SPI_GETFONTSMOOTHINGCONTRAST => 1200u32,
                SPI_GETWHEELSCROLLLINES | SPI_GETWHEELSCROLLCHARS => 3u32,
                SPI_GETSCREENSAVEACTIVE => 0u32,
                _ => FE_FONTSMOOTHINGORIENTATIONRGB,
            };
            // SAFETY: Pemanggil Win64 menjamin `pv_param` writable 4 byte (`BOOL`/`UINT`) bila non-null.
            unsafe { pv_param.cast::<u32>().write_unaligned(val) };
            return 1;
        }
        SPI_GETNONCLIENTMETRICS => {}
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
                pv_param.add(4).cast::<i32>().write_unaligned(1);
                pv_param.add(8).cast::<i32>().write_unaligned(17);
                pv_param.add(12).cast::<i32>().write_unaligned(17);
                pv_param.add(16).cast::<i32>().write_unaligned(36);
                pv_param.add(20).cast::<i32>().write_unaligned(22);
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(24), 92);
                pv_param.add(116).cast::<i32>().write_unaligned(22);
                pv_param.add(120).cast::<i32>().write_unaligned(22);
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(124), 92);
                pv_param.add(216).cast::<i32>().write_unaligned(19);
                pv_param.add(220).cast::<i32>().write_unaligned(19);
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(224), 92);
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(316), 92);
                core::ptr::copy_nonoverlapping(lf.as_ptr(), pv_param.add(408), 92);
                if write_len >= NCM_SIZE {
                    pv_param.add(500).cast::<i32>().write_unaligned(4);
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
