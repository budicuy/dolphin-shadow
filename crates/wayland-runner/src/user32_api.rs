// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin host `USER32.dll` (25 simbol DXVK) terhubung ke `WaylandConnection` dan `WindowRegistry`.

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::nt_types::ModuleHandle;
use windows_runtime::symbol_registry::{SymbolId, SymbolRegistry};
use windows_runtime::unicode::utf16le_to_utf8;
use windows_runtime::window_types::{
    RectLayout, WindowClassRecord, WindowHandle, WindowRegistry,
};
use windows_runtime::Win32Error;

use crate::wayland_client::{WaylandConnection, WaylandWindowHandle};

/// Handle sintetis modul builtin `user32.dll`.
pub const BUILTIN_USER32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0006);

const DM_BITSPERPEL: u32 = 0x0004_0000;
const DM_PELSWIDTH: u32 = 0x0008_0000;
const DM_PELSHEIGHT: u32 = 0x0010_0000;
const DM_DISPLAYFREQUENCY: u32 = 0x0040_0000;
const MONITORINFOF_PRIMARY: u32 = 1;
const PRIMARY_MONITOR_HANDLE: u64 = 0x0002_0001;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const ERROR_SUCCESS: u32 = 0;

/// WndClassExWLayout - Layout ABI `WNDCLASSEXW` Windows x64 (80 byte).
#[repr(C)]
pub struct WndClassExWLayout {
    /// Ukuran struktur (`80`).
    pub cb_size: u32,
    /// Bitmask style kelas.
    pub style: u32,
    /// Alamat callback `WNDPROC`.
    pub wnd_proc: u64,
    /// Extra byte kelas.
    pub cls_extra: i32,
    /// Extra byte jendela.
    pub wnd_extra: i32,
    /// Handle modul `HINSTANCE`.
    pub instance: u64,
    /// Handle icon.
    pub icon: u64,
    /// Handle cursor.
    pub cursor: u64,
    /// Handle background brush.
    pub background: u64,
    /// Nama menu UTF-16LE.
    pub menu_name: *const u16,
    /// Nama kelas UTF-16LE.
    pub class_name: *const u16,
    /// Handle icon kecil.
    pub icon_sm: u64,
}

const _: () = assert!(core::mem::size_of::<WndClassExWLayout>() == 80);
const _: () = assert!(core::mem::offset_of!(WndClassExWLayout, wnd_proc) == 8);
const _: () = assert!(core::mem::offset_of!(WndClassExWLayout, class_name) == 64);

/// MonitorInfoLayout - Layout ABI `MONITORINFO` Windows (40 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MonitorInfoLayout {
    /// Ukuran struktur (`40` atau `104` untuk `MONITORINFOEXW`).
    pub cb_size: u32,
    /// Persegi panjang penuh monitor.
    pub rc_monitor: RectLayout,
    /// Area kerja monitor.
    pub rc_work: RectLayout,
    /// Flag monitor (`MONITORINFOF_PRIMARY = 1`).
    pub dw_flags: u32,
}

const _: () = assert!(core::mem::size_of::<MonitorInfoLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(MonitorInfoLayout, rc_monitor) == 4);
const _: () = assert!(core::mem::offset_of!(MonitorInfoLayout, rc_work) == 20);
const _: () = assert!(core::mem::offset_of!(MonitorInfoLayout, dw_flags) == 36);

/// DevModeWLayout - Layout ABI `DEVMODEW` Windows x64 (220 byte).
#[repr(C)]
pub struct DevModeWLayout {
    /// Nama perangkat UTF-16LE.
    pub dm_device_name: [u16; 32],
    /// Versi spesifikasi.
    pub dm_spec_version: u16,
    /// Versi driver.
    pub dm_driver_version: u16,
    /// Ukuran struktur (`220`).
    pub dm_size: u16,
    /// Ukuran data ekstra driver.
    pub dm_driver_extra: u16,
    /// Bitmask field valid (`DM_*`).
    pub dm_fields: u32,
    /// Area posisi/orientasi display (`16` byte).
    pub dm_position_union: [u8; 16],
    /// Field warna/duplex/resolusi/tt/collate (`10` byte).
    pub dm_printer_misc: [u8; 10],
    /// Nama form UTF-16LE.
    pub dm_form_name: [u16; 32],
    /// Piksel logis per inci.
    pub dm_log_pixels: u16,
    /// Kedalaman warna (bit per piksel).
    pub dm_bits_per_pel: u32,
    /// Lebar layar dalam piksel.
    pub dm_pels_width: u32,
    /// Tinggi layar dalam piksel.
    pub dm_pels_height: u32,
    /// Flag display.
    pub dm_display_flags: u32,
    /// Refresh rate (Hz).
    pub dm_display_frequency: u32,
    /// Sisa field ICM/panning (`32` byte).
    pub dm_tail: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<DevModeWLayout>() == 220);
const _: () = assert!(core::mem::offset_of!(DevModeWLayout, dm_size) == 68);
const _: () = assert!(core::mem::offset_of!(DevModeWLayout, dm_fields) == 72);
const _: () = assert!(core::mem::offset_of!(DevModeWLayout, dm_bits_per_pel) == 168);
const _: () = assert!(core::mem::offset_of!(DevModeWLayout, dm_pels_width) == 172);
const _: () = assert!(core::mem::offset_of!(DevModeWLayout, dm_pels_height) == 176);
const _: () = assert!(core::mem::offset_of!(DevModeWLayout, dm_display_frequency) == 184);

struct User32State {
    registry: WindowRegistry,
    wayland: Option<WaylandConnection>,
    windows: Vec<(u64, Box<WaylandWindowHandle>)>,
}

static USER32_STATE: OnceLock<Mutex<User32State>> = OnceLock::new();
static NEXT_NATIVE_ID: AtomicU64 = AtomicU64::new(1);

fn state_lock() -> &'static Mutex<User32State> {
    USER32_STATE.get_or_init(|| {
        Mutex::new(User32State {
            registry: WindowRegistry::new(),
            wayland: None,
            windows: Vec::new(),
        })
    })
}

fn ensure_wayland(state: &mut User32State) -> Result<&mut WaylandConnection, String> {
    if state.wayland.is_none() {
        let conn = WaylandConnection::connect()?;
        state.wayland = Some(conn);
    }
    state
        .wayland
        .as_mut()
        .ok_or_else(|| "Wayland connection missing".to_string())
}

fn is_atom_ptr(ptr: *const u16) -> Option<u16> {
    let addr = ptr.addr();
    if (1..=0xFFFF).contains(&addr) {
        u16::try_from(addr).ok()
    } else {
        None
    }
}

fn read_wide_cstr(ptr: *const u16, max_len: usize) -> SmallVec<[u16; 64]> {
    let mut out = SmallVec::new();
    if ptr.is_null() || is_atom_ptr(ptr).is_some() {
        return out;
    }
    for idx in 0..max_len {
        // SAFETY: Pemanggil Win64 menjamin string UTF-16LE diakhiri null unit `0`;
        // `read_unaligned` mencegah UB bila pointer tidak selaras 2 byte.
        let unit = unsafe { ptr.add(idx).read_unaligned() };
        if unit == 0 {
            break;
        }
        out.push(unit);
    }
    out
}

fn wide_to_utf8_string(units: &[u16]) -> String {
    let bytes = utf16le_to_utf8(units);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// lookup_wayland_window_ptrs - Mengambil pointer `(wl_display*, wl_surface*)` asli milik `hwnd`.
///
/// # Parameters
/// - `hwnd`: Handle `HWND` Windows yang dibuat lewat `CreateWindowExW`.
///
/// # Returns
/// `Some((wl_display, wl_surface))` bila jendela Wayland masih hidup.
pub fn lookup_wayland_window_ptrs(hwnd: u64) -> Option<(*mut u8, *mut u8)> {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let native_id = guard.registry.get(WindowHandle(hwnd))?.native_handle;
    let (_, wl_win) = guard.windows.iter().find(|(id, _)| *id == native_id)?;
    Some((wl_win.display, wl_win.surface))
}

/// active_wayland_display_ptr - Mengembalikan `wl_display*` aktif bila koneksi Wayland sudah terbuka.
pub fn active_wayland_display_ptr() -> Option<*mut u8> {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if guard.wayland.is_none() {
        let conn = WaylandConnection::connect().ok()?;
        guard.wayland = Some(conn);
    }
    guard.wayland.as_ref().map(WaylandConnection::display_ptr)
}

/// pump_wayland_events - Memproses event Wayland tertunda (`ping`/`pong`, `configure`).
pub fn pump_wayland_events() {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(conn) = guard.wayland.as_ref() {
        let _ = conn.dispatch_pending();
    }
}

extern "win64" fn user32_adjust_window_rect_ex(
    rect: *mut RectLayout,
    style: u32,
    has_menu: i32,
    ex_style: u32,
) -> i32 {
    if rect.is_null() {
        linux_host::set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        linux_host::trace_named_call("user32.dll", "AdjustWindowRectEx", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `rect` non-null dan writable sepanjang 16 byte.
    unsafe {
        let r = &mut *rect;
        r.adjust_for_style(style, ex_style, has_menu != 0);
    }
    linux_host::trace_named_call("user32.dll", "AdjustWindowRectEx", 1);
    1
}

extern "win64" fn user32_change_display_settings_ex_w(
    _device_name: *const u16,
    _dev_mode: *const DevModeWLayout,
    _hwnd: u64,
    _flags: u32,
    _lparam: *mut u8,
) -> i32 {
    // DISP_CHANGE_SUCCESSFUL = 0.
    linux_host::trace_named_call("user32.dll", "ChangeDisplaySettingsExW", 0);
    0
}

extern "win64" fn user32_register_class_ex_w(wc_ptr: *const WndClassExWLayout) -> u16 {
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

extern "win64" fn user32_create_window_ex_w(
    ex_style: u32,
    class_name_ptr: *const u16,
    window_name_ptr: *const u16,
    style: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    _parent: u64,
    _menu: u64,
    instance: u64,
    _param: *mut u8,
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
    let w = if width > 0 { width } else { 1280 };
    let h = if height > 0 { height } else { 720 };
    let left = if x == i32::MIN { 0 } else { x };
    let top = if y == i32::MIN { 0 } else { y };

    let hwnd_opt = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if guard.registry.find_class(&class_name).is_none() {
            None
        } else {
            let wl_result = ensure_wayland(&mut guard).and_then(|conn| conn.create_window(&title_utf8, w, h));
            match wl_result {
                Ok(wl_win) => {
                    let native_id = NEXT_NATIVE_ID.fetch_add(1, Ordering::Relaxed);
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
                        guard.windows.push((native_id, wl_win));
                        Some(hwnd.0)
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
    };

    let hwnd = hwnd_opt.unwrap_or(0);
    if hwnd != 0 {
        pump_wayland_events();
    }
    linux_host::trace_named_call("user32.dll", "CreateWindowExW", hwnd);
    hwnd
}

extern "win64" fn user32_def_window_proc_w(
    _hwnd: u64,
    _msg: u32,
    _wparam: u64,
    _lparam: i64,
) -> i64 {
    linux_host::trace_named_call("user32.dll", "DefWindowProcW", 0);
    0
}

extern "win64" fn user32_destroy_window(hwnd: u64) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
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
    linux_host::trace_named_call("user32.dll", "DestroyWindow", 1);
    1
}

extern "win64" fn user32_display_config_get_device_info(_header: *mut u8) -> u32 {
    // ERROR_NOT_SUPPORTED = 50.
    linux_host::trace_named_call("user32.dll", "DisplayConfigGetDeviceInfo", 50);
    50
}

extern "win64" fn user32_enum_display_monitors(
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

extern "win64" fn user32_enum_display_settings_w(
    _device_name: *const u16,
    _mode_num: u32,
    dev_mode_out: *mut DevModeWLayout,
) -> i32 {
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

extern "win64" fn user32_get_client_rect(hwnd: u64, rect_out: *mut RectLayout) -> i32 {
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

extern "win64" fn user32_get_display_config_buffer_sizes(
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

extern "win64" fn user32_get_foreground_window() -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let hwnd = guard.registry.foreground_window().map_or(0, |h| h.0);
    linux_host::trace_named_call("user32.dll", "GetForegroundWindow", hwnd);
    hwnd
}

extern "win64" fn user32_get_menu(_hwnd: u64) -> u64 {
    linux_host::trace_named_call("user32.dll", "GetMenu", 0);
    0
}

extern "win64" fn user32_get_monitor_info_w(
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
    // SAFETY: Pemanggil menjamin `info_out` non-null dan writable minimal 40 byte.
    unsafe {
        let info = &mut *info_out;
        info.rc_monitor = rect;
        info.rc_work = rect;
        info.dw_flags = MONITORINFOF_PRIMARY;
    }
    linux_host::trace_named_call("user32.dll", "GetMonitorInfoW", 1);
    1
}

extern "win64" fn user32_get_window_long_ptr_a(hwnd: u64, index: i32) -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = guard
        .registry
        .get_window_long(WindowHandle(hwnd), index)
        .unwrap_or(0);
    linux_host::trace_named_call("user32.dll", "GetWindowLongPtrA", val);
    val
}

extern "win64" fn user32_get_window_long_w(hwnd: u64, index: i32) -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = guard
        .registry
        .get_window_long(WindowHandle(hwnd), index)
        .unwrap_or(0);
    let truncated = u32::try_from(val & 0xFFFF_FFFF).unwrap_or(0);
    linux_host::trace_named_call("user32.dll", "GetWindowLongW", u64::from(truncated));
    i32::from_ne_bytes(truncated.to_ne_bytes())
}

extern "win64" fn user32_get_window_rect(hwnd: u64, rect_out: *mut RectLayout) -> i32 {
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

extern "win64" fn user32_is_window(hwnd: u64) -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let alive = i32::from(guard.registry.is_window(WindowHandle(hwnd)));
    linux_host::trace_named_call("user32.dll", "IsWindow", u64::from(alive != 0));
    alive
}

extern "win64" fn user32_monitor_from_point(_pt_packed: u64, _flags: u32) -> u64 {
    linux_host::trace_named_call("user32.dll", "MonitorFromPoint", PRIMARY_MONITOR_HANDLE);
    PRIMARY_MONITOR_HANDLE
}

extern "win64" fn user32_move_window(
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

extern "win64" fn user32_offset_rect(rect: *mut RectLayout, dx: i32, dy: i32) -> i32 {
    if rect.is_null() {
        linux_host::trace_named_call("user32.dll", "OffsetRect", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `rect` non-null dan writable 16 byte.
    unsafe { (*rect).offset_rect(dx, dy) };
    linux_host::trace_named_call("user32.dll", "OffsetRect", 1);
    1
}

extern "win64" fn user32_query_display_config(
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

extern "win64" fn user32_set_rect(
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

extern "win64" fn user32_set_window_long_w(hwnd: u64, index: i32, new_long: i32) -> i32 {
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

extern "win64" fn user32_set_window_pos(
    hwnd: u64,
    _insert_after: u64,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = guard.registry.get(WindowHandle(hwnd)) else {
        linux_host::trace_named_call("user32.dll", "SetWindowPos", 0);
        return 0;
    };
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
pub fn resolve_user32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let id = SymbolRegistry::wave_two_b().resolve("user32.dll", name)?;
    let raw = match id {
        SymbolId::AdjustWindowRectEx => (user32_adjust_window_rect_ex as *const ()).addr(),
        SymbolId::ChangeDisplaySettingsExW => {
            (user32_change_display_settings_ex_w as *const ()).addr()
        }
        SymbolId::CreateWindowExW => (user32_create_window_ex_w as *const ()).addr(),
        SymbolId::DefWindowProcW => (user32_def_window_proc_w as *const ()).addr(),
        SymbolId::DestroyWindow => (user32_destroy_window as *const ()).addr(),
        SymbolId::DisplayConfigGetDeviceInfo => {
            (user32_display_config_get_device_info as *const ()).addr()
        }
        SymbolId::EnumDisplayMonitors => (user32_enum_display_monitors as *const ()).addr(),
        SymbolId::EnumDisplaySettingsW => (user32_enum_display_settings_w as *const ()).addr(),
        SymbolId::GetClientRect => (user32_get_client_rect as *const ()).addr(),
        SymbolId::GetDisplayConfigBufferSizes => {
            (user32_get_display_config_buffer_sizes as *const ()).addr()
        }
        SymbolId::GetForegroundWindow => (user32_get_foreground_window as *const ()).addr(),
        SymbolId::GetMenu => (user32_get_menu as *const ()).addr(),
        SymbolId::GetMonitorInfoW => (user32_get_monitor_info_w as *const ()).addr(),
        SymbolId::GetWindowLongPtrA => (user32_get_window_long_ptr_a as *const ()).addr(),
        SymbolId::GetWindowLongW => (user32_get_window_long_w as *const ()).addr(),
        SymbolId::GetWindowRect => (user32_get_window_rect as *const ()).addr(),
        SymbolId::IsWindow => (user32_is_window as *const ()).addr(),
        SymbolId::MonitorFromPoint => (user32_monitor_from_point as *const ()).addr(),
        SymbolId::MoveWindow => (user32_move_window as *const ()).addr(),
        SymbolId::OffsetRect => (user32_offset_rect as *const ()).addr(),
        SymbolId::QueryDisplayConfig => (user32_query_display_config as *const ()).addr(),
        SymbolId::RegisterClassExW => (user32_register_class_ex_w as *const ()).addr(),
        SymbolId::SetRect => (user32_set_rect as *const ()).addr(),
        SymbolId::SetWindowLongW => (user32_set_window_long_w as *const ()).addr(),
        SymbolId::SetWindowPos => (user32_set_window_pos as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(raw).ok()?))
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

#[cfg(test)]
mod tests {
    use super::*;
    use windows_runtime::symbol_registry::WAVE_TWO_B_SYMBOLS;

    #[test]
    fn user32_handles_null_invalid_destroyed_hwnd_and_rect_edges() {
        assert_eq!(user32_set_rect(core::ptr::null_mut(), 0, 0, 10, 10), 0);
        assert_eq!(user32_offset_rect(core::ptr::null_mut(), 1, 1), 0);
        assert_eq!(
            user32_adjust_window_rect_ex(core::ptr::null_mut(), 0, 0, 0),
            0
        );

        let mut rect = RectLayout {
            left: i32::MAX - 2,
            top: i32::MIN + 2,
            right: i32::MAX,
            bottom: i32::MIN + 10,
        };
        assert_eq!(user32_offset_rect(&mut rect, 100, -100), 1);
        assert_eq!(rect.left, i32::MAX);
        assert_eq!(rect.top, i32::MIN);

        assert_eq!(user32_is_window(0), 0);
        assert_eq!(user32_destroy_window(0xDEAD), 0);
        assert_eq!(user32_get_client_rect(0, &mut rect), 0);

        let class_name: [u16; 9] = [
            b'U' as u16,
            b'n' as u16,
            b'r' as u16,
            b'e' as u16,
            b'g' as u16,
            b'C' as u16,
            b'l' as u16,
            b's' as u16,
            0,
        ];
        assert_eq!(
            user32_create_window_ex_w(
                0,
                class_name.as_ptr(),
                core::ptr::null(),
                0,
                0,
                0,
                320,
                240,
                0,
                0,
                0,
                core::ptr::null_mut(),
            ),
            0
        );
    }

    #[test]
    fn user32_resolves_all_twenty_five_wave_two_b_symbols() {
        let mut count = 0usize;
        for entry in &WAVE_TWO_B_SYMBOLS {
            if entry.library == "user32.dll" {
                let resolved = resolve_user32_symbol(SymbolLookup::Name(entry.name));
                assert!(resolved.is_some(), "missing user32 symbol: {}", entry.name);
                count += 1;
            }
        }
        assert_eq!(count, 25);
    }

    #[test]
    fn user32_rejects_atom_in_register_class_and_handles_atom_in_create_window() {
        let atom_ptr = core::ptr::without_provenance::<u16>(1);
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: 0x1000,
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x2000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: atom_ptr,
            icon_sm: 0,
        };
        assert_eq!(user32_register_class_ex_w(&wc), 0);

        // Atom tak terdaftar harus gagal bersih tanpa SIGSEGV.
        let invalid_atom = core::ptr::without_provenance::<u16>(0xF001);
        assert_eq!(
            user32_create_window_ex_w(
                0,
                invalid_atom,
                core::ptr::null(),
                0,
                0,
                0,
                64,
                64,
                0,
                0,
                0,
                core::ptr::null_mut(),
            ),
            0
        );
    }
}
