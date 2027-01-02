// Copyright (c) budicuy by dolphin developer 2026
//! Konstanta, layout ABI `#[repr(C)]`, tabel kursor sistem, dan `GLOBAL_KEY_BITMAP`.



use windows_runtime::input::window_types::{
    PointLayout, RectLayout,
};

use crate::backend::input::hub::AtomicKeyBitmap;




pub(super) const DM_BITSPERPEL: u32 = 0x0004_0000;
pub(super) const DM_PELSWIDTH: u32 = 0x0008_0000;
pub(super) const DM_PELSHEIGHT: u32 = 0x0010_0000;
pub(super) const DM_DISPLAYFREQUENCY: u32 = 0x0040_0000;
pub(super) const MONITORINFOF_PRIMARY: u32 = 1;
pub(super) const PRIMARY_MONITOR_HANDLE: u64 = 0x0002_0001;
pub(super) const DESKTOP_WINDOW_HANDLE: u64 = 0x0001_0001;
pub(super) const DC_HANDLE_BASE: u64 = 0x0050_0001;
pub(super) const MAX_TRACKED_DCS: usize = 4096;
pub(super) const SWP_NOSIZE: u32 = 0x0001;
pub(super) const SWP_NOMOVE: u32 = 0x0002;
pub(super) const ERROR_SUCCESS: u32 = 0;
#[cfg(test)]
pub(super) const RID_INPUT: u32 = 0x1000_0003;
pub(super) const HWND_MESSAGE: u64 = 0xFFFF_FFFF_FFFF_FFFD;
pub(super) const WS_VISIBLE: u32 = 0x1000_0000;
pub(super) const WS_CHILD: u32 = 0x4000_0000;
pub(super) const WS_POPUP: u32 = 0x8000_0000;
pub(super) const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
pub(super) const WS_EX_LAYERED: u32 = 0x0008_0000;
pub(super) const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
pub(super) const WM_CREATE: u32 = 0x0001;
pub(super) const WM_DESTROY: u32 = 0x0002;
pub(super) const WM_CLOSE: u32 = 0x0010;
pub(super) const WM_NCCREATE: u32 = 0x0081;
pub(super) const WM_NCDESTROY: u32 = 0x0082;
pub(super) const WM_SIZE: u32 = 0x0005;
pub(super) const WM_ACTIVATE: u32 = 0x0006;
pub(super) const WM_SETFOCUS: u32 = 0x0007;
pub(super) const WM_KILLFOCUS: u32 = 0x0008;
pub(super) const WM_PAINT: u32 = 0x000F;
pub(super) const WM_ERASEBKGND: u32 = 0x0014;
pub(super) const WM_SHOWWINDOW: u32 = 0x0018;
pub(super) const WM_ACTIVATEAPP: u32 = 0x001C;
pub(super) const WM_SYSCOMMAND: u32 = 0x0112;
pub(super) const SC_CLOSE: u64 = 0xF060;
pub(super) const WM_TIMER: u32 = 0x0113;

/// PaintStructLayout - Layout ABI `PAINTSTRUCT` Windows x64 (72 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct PaintStructLayout {
    pub(super) hdc: u64,
    pub(super) f_erase: i32,
    pub(super) rc_paint: RectLayout,
    pub(super) f_restore: i32,
    pub(super) f_inc_update: i32,
    pub(super) rgb_reserved: [u8; 32],
    pub(super) _pad: u32,
}

const _: () = assert!(core::mem::size_of::<PaintStructLayout>() == 72);
const _: () = assert!(core::mem::offset_of!(PaintStructLayout, rc_paint) == 12);
const _: () = assert!(core::mem::offset_of!(PaintStructLayout, rgb_reserved) == 36);
pub(super) const MONITORINFOEXW_SIZE: u32 = 104;
pub(super) const MONITORINFOEXA_SIZE: u32 = 72;
pub(super) const DISPLAY_DEVICE_ACTIVE: u32 = 0x0000_0001;
pub(super) const DISPLAY_DEVICE_PRIMARY_DEVICE: u32 = 0x0000_0004;

/// CreateStructWLayout - Layout ABI `CREATESTRUCTW` Windows x64 (80 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct CreateStructWLayout {
    pub(super) lp_create_params: u64,
    pub(super) h_instance: u64,
    pub(super) h_menu: u64,
    pub(super) hwnd_parent: u64,
    pub(super) cy: i32,
    pub(super) cx: i32,
    pub(super) y: i32,
    pub(super) x: i32,
    pub(super) style: i32,
    pub(super) padding0: u32,
    pub(super) lpsz_name: u64,
    pub(super) lpsz_class: u64,
    pub(super) dw_ex_style: u32,
    pub(super) padding1: u32,
}

const _: () = assert!(core::mem::size_of::<CreateStructWLayout>() == 80);
const _: () = assert!(core::mem::offset_of!(CreateStructWLayout, style) == 48);
const _: () = assert!(core::mem::offset_of!(CreateStructWLayout, dw_ex_style) == 72);

/// WindowPlacementLayout - Layout ABI `WINDOWPLACEMENT` Windows x64 (44 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowPlacementLayout {
    /// Ukuran struktur (`44`).
    pub length: u32,
    /// Flag penempatan jendela.
    pub flags: u32,
    /// Status tampilan (`SW_SHOWNORMAL = 1`).
    pub show_cmd: u32,
    /// Posisi saat diminimalkan.
    pub pt_min_position: PointLayout,
    /// Posisi saat dimaksimalkan.
    pub pt_max_position: PointLayout,
    /// Persegi panjang normal jendela.
    pub rc_normal_position: RectLayout,
}

const _: () = assert!(core::mem::size_of::<WindowPlacementLayout>() == 44);
const _: () = assert!(core::mem::offset_of!(WindowPlacementLayout, rc_normal_position) == 28);

/// DisplayDeviceALayout - Layout ABI `DISPLAY_DEVICEA` Windows x64 (424 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DisplayDeviceALayout {
    /// Ukuran struktur (`424`).
    pub cb: u32,
    /// Nama perangkat (`\\.\DISPLAY1`).
    pub device_name: [u8; 32],
    /// Deskripsi perangkat.
    pub device_string: [u8; 128],
    /// Bitflag `DISPLAY_DEVICE_*`.
    pub state_flags: u32,
    /// ID perangkat.
    pub device_id: [u8; 128],
    /// Kunci registri perangkat.
    pub device_key: [u8; 128],
}

impl Default for DisplayDeviceALayout {
    fn default() -> Self {
        Self {
            cb: 424,
            device_name: [0; 32],
            device_string: [0; 128],
            state_flags: 0,
            device_id: [0; 128],
            device_key: [0; 128],
        }
    }
}

const _: () = assert!(core::mem::size_of::<DisplayDeviceALayout>() == 424);
const _: () = assert!(core::mem::offset_of!(DisplayDeviceALayout, state_flags) == 164);

/// DisplayDeviceWLayout - Layout ABI `DISPLAY_DEVICEW` Windows x64 (840 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DisplayDeviceWLayout {
    /// Ukuran struktur (`840`).
    pub cb: u32,
    /// Nama perangkat UTF-16LE (`\\.\DISPLAY1`).
    pub device_name: [u16; 32],
    /// Deskripsi perangkat UTF-16LE.
    pub device_string: [u16; 128],
    /// Bitflag `DISPLAY_DEVICE_*`.
    pub state_flags: u32,
    /// ID perangkat UTF-16LE.
    pub device_id: [u16; 128],
    /// Kunci registri perangkat UTF-16LE.
    pub device_key: [u16; 128],
}

impl Default for DisplayDeviceWLayout {
    fn default() -> Self {
        Self {
            cb: 840,
            device_name: [0; 32],
            device_string: [0; 128],
            state_flags: 0,
            device_id: [0; 128],
            device_key: [0; 128],
        }
    }
}

const _: () = assert!(core::mem::size_of::<DisplayDeviceWLayout>() == 840);
const _: () = assert!(core::mem::offset_of!(DisplayDeviceWLayout, state_flags) == 324);

/// RawInputDeviceLayout - Layout ABI `RAWINPUTDEVICE` Windows x64 (16 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RawInputDeviceLayout {
    /// Usage page HID (`1` = generic desktop).
    pub us_usage_page: u16,
    /// Usage ID HID (`2` = mouse).
    pub us_usage: u16,
    /// Bitmask `RIDEV_*`.
    pub dw_flags: u32,
    /// Target `HWND` (opsional).
    pub hwnd_target: u64,
}

const _: () = assert!(core::mem::size_of::<RawInputDeviceLayout>() == 16);

/// RawInputHeaderLayout - Layout ABI `RAWINPUTHEADER` Windows x64 (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RawInputHeaderLayout {
    /// Jenis perangkat (`RIM_TYPEMOUSE = 0`).
    pub dw_type: u32,
    /// Ukuran total struktur `RAWINPUT` (`48`).
    pub dw_size: u32,
    /// Handle perangkat sintetis.
    pub h_device: u64,
    /// Parameter pesan `wParam`.
    pub w_param: u64,
}

const _: () = assert!(core::mem::size_of::<RawInputHeaderLayout>() == 24);

/// RawMouseLayout - Layout ABI `RAWMOUSE` Windows x64 (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RawMouseLayout {
    /// Flag gerak mouse (`MOUSE_MOVE_RELATIVE = 0`).
    pub us_flags: u16,
    /// Padding union `ulButtons`.
    pub pad0: u16,
    /// Bitmask tombol berubah.
    pub us_button_flags: u16,
    /// Data roda mouse.
    pub us_button_data: u16,
    /// Status tombol mentah.
    pub ul_raw_buttons: u32,
    /// Delta horizontal relatif.
    pub l_last_x: i32,
    /// Delta vertikal relatif.
    pub l_last_y: i32,
    /// Data ekstra perangkat.
    pub ul_extra_information: u32,
}

const _: () = assert!(core::mem::size_of::<RawMouseLayout>() == 24);

/// RawInputMouseLayout - Layout ABI gabungan `RAWINPUT` mouse Windows x64 (48 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RawInputMouseLayout {
    /// Header 24 byte.
    pub header: RawInputHeaderLayout,
    /// Payload mouse 24 byte.
    pub mouse: RawMouseLayout,
}

const _: () = assert!(core::mem::size_of::<RawInputMouseLayout>() == 48);
const _: () = assert!(core::mem::offset_of!(RawInputMouseLayout, mouse) == 24);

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

pub(super) struct Win32Timer {
    pub(super) owner_tid: u32,
    pub(super) hwnd: u64,
    pub(super) id_event: u64,
    pub(super) elapse_ms: u32,
    pub(super) next_fire: std::time::Instant,
    pub(super) timer_proc: u64,
}

pub(super) const DEFAULT_CURSOR_HANDLE: u64 = 0x0001_0001;
pub(super) const CUSTOM_CURSOR_HANDLE_BASE: u64 = 0x0001_0100;

pub(super) enum CursorRecord {
    System(u32),
    Custom(windows_runtime::input::cursor_bitmap::ConvertedCursor),
}

pub(super) fn system_cursor_table() -> &'static [(u64, u32)] {
    use crate::backend::wayland::protocol::{
        WP_CURSOR_SHAPE_ALL_SCROLL, WP_CURSOR_SHAPE_CROSSHAIR, WP_CURSOR_SHAPE_DEFAULT,
        WP_CURSOR_SHAPE_EW_RESIZE, WP_CURSOR_SHAPE_HELP, WP_CURSOR_SHAPE_NESW_RESIZE,
        WP_CURSOR_SHAPE_NOT_ALLOWED, WP_CURSOR_SHAPE_NS_RESIZE, WP_CURSOR_SHAPE_NWSE_RESIZE,
        WP_CURSOR_SHAPE_POINTER, WP_CURSOR_SHAPE_PROGRESS, WP_CURSOR_SHAPE_TEXT,
        WP_CURSOR_SHAPE_WAIT,
    };
    &[
        (32512, WP_CURSOR_SHAPE_DEFAULT),      // IDC_ARROW
        (32513, WP_CURSOR_SHAPE_TEXT),         // IDC_IBEAM
        (32514, WP_CURSOR_SHAPE_WAIT),         // IDC_WAIT
        (32515, WP_CURSOR_SHAPE_CROSSHAIR),    // IDC_CROSS
        (32642, WP_CURSOR_SHAPE_NWSE_RESIZE),  // IDC_SIZENWSE
        (32643, WP_CURSOR_SHAPE_NESW_RESIZE),  // IDC_SIZENESW
        (32644, WP_CURSOR_SHAPE_EW_RESIZE),    // IDC_SIZEWE
        (32645, WP_CURSOR_SHAPE_NS_RESIZE),    // IDC_SIZENS
        (32646, WP_CURSOR_SHAPE_ALL_SCROLL),   // IDC_SIZEALL
        (32648, WP_CURSOR_SHAPE_NOT_ALLOWED),  // IDC_NO
        (32649, WP_CURSOR_SHAPE_POINTER),      // IDC_HAND
        (32650, WP_CURSOR_SHAPE_PROGRESS),     // IDC_APPSTARTING
        (32651, WP_CURSOR_SHAPE_HELP),         // IDC_HELP
    ]
}

pub(super) fn lookup_system_cursor(cursor_id: u64) -> Option<(u64, u32)> {
    system_cursor_table()
        .iter()
        .enumerate()
        .find_map(|(idx, &(idc, shape))| {
            if idc == cursor_id {
                Some((DEFAULT_CURSOR_HANDLE.saturating_add(idx as u64), shape))
            } else {
                None
            }
        })
}

pub(super) fn system_shape_for_handle(handle: u64) -> Option<u32> {
    let idx = handle.checked_sub(DEFAULT_CURSOR_HANDLE)?;
    let (_, shape) = system_cursor_table().get(usize::try_from(idx).ok()?)?;
    Some(*shape)
}
pub(super) const WM_MBUTTONDOWN: u32 = 0x0207;
pub(super) const WM_MBUTTONUP: u32 = 0x0208;
pub(super) const WM_XBUTTONDOWN: u32 = 0x020B;
pub(super) const WM_XBUTTONUP: u32 = 0x020C;
pub(super) const RI_MOUSE_LEFT_BUTTON_DOWN: u16 = 0x0001;
pub(super) const RI_MOUSE_LEFT_BUTTON_UP: u16 = 0x0002;
pub(super) const RI_MOUSE_RIGHT_BUTTON_DOWN: u16 = 0x0004;
pub(super) const RI_MOUSE_RIGHT_BUTTON_UP: u16 = 0x0008;
pub(super) const RI_MOUSE_MIDDLE_BUTTON_DOWN: u16 = 0x0010;
pub(super) const RI_MOUSE_MIDDLE_BUTTON_UP: u16 = 0x0020;
pub(super) const RI_MOUSE_BUTTON_4_DOWN: u16 = 0x0040;
pub(super) const RI_MOUSE_BUTTON_4_UP: u16 = 0x0080;
pub(super) const RI_MOUSE_BUTTON_5_DOWN: u16 = 0x0100;
pub(super) const RI_MOUSE_BUTTON_5_UP: u16 = 0x0200;
pub(super) const RI_MOUSE_WHEEL: u16 = 0x0400;
pub(super) const RI_MOUSE_HWHEEL: u16 = 0x0800;
pub(super) const RI_KEY_BREAK: u16 = 0x0001;
pub(super) const RI_KEY_E0: u16 = 0x0002;

/// Bitmap 256 virtual-key global bebas-lock untuk hot-path `GetAsyncKeyState`/`GetKeyState`.
pub(super) static GLOBAL_KEY_BITMAP: AtomicKeyBitmap = AtomicKeyBitmap::new();

/// DevModeALayout - Representasi ABI `DEVMODEA` Windows x64 (156 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DevModeALayout {
    pub(super) dm_device_name: [u8; 32],
    pub(super) dm_spec_version: u16,
    pub(super) dm_driver_version: u16,
    pub(super) dm_size: u16,
    pub(super) dm_driver_extra: u16,
    pub(super) dm_fields: u32,
    pub(super) dm_union_display: [u8; 16],
    pub(super) dm_color: i16,
    pub(super) dm_duplex: i16,
    pub(super) dm_y_resolution: i16,
    pub(super) dm_tt_option: i16,
    pub(super) dm_collate: i16,
    pub(super) dm_form_name: [u8; 32],
    pub(super) dm_log_pixels: u16,
    pub(super) dm_bits_per_pel: u32,
    pub(super) dm_pels_width: u32,
    pub(super) dm_pels_height: u32,
    pub(super) dm_display_flags: u32,
    pub(super) dm_display_frequency: u32,
    pub(super) dm_icm_method: u32,
    pub(super) dm_icm_intent: u32,
    pub(super) dm_media_type: u32,
    pub(super) dm_dither_type: u32,
    pub(super) dm_reserved1: u32,
    pub(super) dm_reserved2: u32,
    pub(super) dm_panning_width: u32,
    pub(super) dm_panning_height: u32,
}

impl DevModeALayout {
    #[cfg(test)]
    pub(super) const fn zeroed() -> Self {
        Self {
            dm_device_name: [0; 32],
            dm_spec_version: 0,
            dm_driver_version: 0,
            dm_size: 0,
            dm_driver_extra: 0,
            dm_fields: 0,
            dm_union_display: [0; 16],
            dm_color: 0,
            dm_duplex: 0,
            dm_y_resolution: 0,
            dm_tt_option: 0,
            dm_collate: 0,
            dm_form_name: [0; 32],
            dm_log_pixels: 0,
            dm_bits_per_pel: 0,
            dm_pels_width: 0,
            dm_pels_height: 0,
            dm_display_frequency: 0,
            dm_display_flags: 0,
            dm_icm_method: 0,
            dm_icm_intent: 0,
            dm_media_type: 0,
            dm_dither_type: 0,
            dm_reserved1: 0,
            dm_reserved2: 0,
            dm_panning_width: 0,
            dm_panning_height: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<DevModeALayout>() == 156);
const _: () = assert!(core::mem::offset_of!(DevModeALayout, dm_size) == 36);
const _: () = assert!(core::mem::offset_of!(DevModeALayout, dm_fields) == 40);
const _: () = assert!(core::mem::offset_of!(DevModeALayout, dm_bits_per_pel) == 104);
const _: () = assert!(core::mem::offset_of!(DevModeALayout, dm_pels_width) == 108);
const _: () = assert!(core::mem::offset_of!(DevModeALayout, dm_pels_height) == 112);
const _: () = assert!(core::mem::offset_of!(DevModeALayout, dm_display_frequency) == 120);

