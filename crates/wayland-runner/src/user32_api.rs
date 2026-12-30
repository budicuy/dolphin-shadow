// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin host `USER32.dll` (DXVK + Wave 3B/3C message loop, raw input, & pointer lock)
//! terhubung ke `WaylandConnection` dan `WindowRegistry`.

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

use linux_host::define_traced_stub;
use linux_host::runtime::traced_stub::StubReturnKind;
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::input::input_fabric::PointerConstraintMode;
use windows_runtime::symbols::{SymbolId, SymbolRegistry};
use windows_runtime::core::unicode::utf16le_to_utf8;
use windows_runtime::input::window_types::{
    KeyStateTable, MessageQueue, MsgLayout, PointLayout, RectLayout, WM_CHAR, WM_INPUT, WM_KEYDOWN,
    WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_QUIT,
    WM_RBUTTONDOWN, WM_RBUTTONUP, WindowClassRecord, WindowHandle, WindowRegistry,
};
use windows_runtime::Win32Error;

use crate::backend::input::hub::{
    AtomicKeyBitmap, InputHub, RawDeviceListEntryLayout, RawInputPacket, RawKeyboardPacket,
    RawMousePacket,
};
#[cfg(test)]
use windows_runtime::input::window_types::{MOUSE_MOVE_RELATIVE, RIM_TYPEMOUSE};

use crate::backend::wayland::{
    FractionalScale120, WaylandConnection, WaylandInputEvent, WaylandWindowHandle,
    logical_coord_to_physical,
};
use crate::backend::input::xkb::{ModifierFlags, XkbKeyText};

/// Handle sintetis modul builtin `user32.dll`.
pub use linux_host::win32::handles::BUILTIN_USER32_HANDLE;

const DM_BITSPERPEL: u32 = 0x0004_0000;
const DM_PELSWIDTH: u32 = 0x0008_0000;
const DM_PELSHEIGHT: u32 = 0x0010_0000;
const DM_DISPLAYFREQUENCY: u32 = 0x0040_0000;
const MONITORINFOF_PRIMARY: u32 = 1;
const PRIMARY_MONITOR_HANDLE: u64 = 0x0002_0001;
const DESKTOP_WINDOW_HANDLE: u64 = 0x0001_0001;
const DC_HANDLE_BASE: u64 = 0x0040_0001;
const MAX_TRACKED_DCS: usize = 4096;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const ERROR_SUCCESS: u32 = 0;
#[cfg(test)]
const RID_INPUT: u32 = 0x1000_0003;
const HWND_MESSAGE: u64 = 0xFFFF_FFFF_FFFF_FFFD;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WM_CREATE: u32 = 0x0001;
const WM_NCCREATE: u32 = 0x0081;
const WM_SIZE: u32 = 0x0005;
const WM_ACTIVATE: u32 = 0x0006;
const WM_SETFOCUS: u32 = 0x0007;
const WM_KILLFOCUS: u32 = 0x0008;
const WM_SHOWWINDOW: u32 = 0x0018;
const WM_ACTIVATEAPP: u32 = 0x001C;
const WM_TIMER: u32 = 0x0113;
const MONITORINFOEXW_SIZE: u32 = 104;
const MONITORINFOEXA_SIZE: u32 = 72;
const DISPLAY_DEVICE_ACTIVE: u32 = 0x0000_0001;
const DISPLAY_DEVICE_PRIMARY_DEVICE: u32 = 0x0000_0004;

/// CreateStructWLayout - Layout ABI `CREATESTRUCTW` Windows x64 (80 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CreateStructWLayout {
    lp_create_params: u64,
    h_instance: u64,
    h_menu: u64,
    hwnd_parent: u64,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    padding0: u32,
    lpsz_name: u64,
    lpsz_class: u64,
    dw_ex_style: u32,
    padding1: u32,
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

struct Win32Timer {
    owner_tid: u32,
    hwnd: u64,
    id_event: u64,
    elapse_ms: u32,
    next_fire: std::time::Instant,
    timer_proc: u64,
}

const DEFAULT_CURSOR_HANDLE: u64 = 0x0001_0001;
const CUSTOM_CURSOR_HANDLE_BASE: u64 = 0x0001_0100;

enum CursorRecord {
    System(u32),
    Custom(windows_runtime::input::cursor_bitmap::ConvertedCursor),
}

fn system_cursor_table() -> &'static [(u64, u32)] {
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

fn lookup_system_cursor(cursor_id: u64) -> Option<(u64, u32)> {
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

fn system_shape_for_handle(handle: u64) -> Option<u32> {
    let idx = handle.checked_sub(DEFAULT_CURSOR_HANDLE)?;
    let (_, shape) = system_cursor_table().get(usize::try_from(idx).ok()?)?;
    Some(*shape)
}
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_XBUTTONDOWN: u32 = 0x020B;
const WM_XBUTTONUP: u32 = 0x020C;
const RI_MOUSE_LEFT_BUTTON_DOWN: u16 = 0x0001;
const RI_MOUSE_LEFT_BUTTON_UP: u16 = 0x0002;
const RI_MOUSE_RIGHT_BUTTON_DOWN: u16 = 0x0004;
const RI_MOUSE_RIGHT_BUTTON_UP: u16 = 0x0008;
const RI_MOUSE_MIDDLE_BUTTON_DOWN: u16 = 0x0010;
const RI_MOUSE_MIDDLE_BUTTON_UP: u16 = 0x0020;
const RI_MOUSE_BUTTON_4_DOWN: u16 = 0x0040;
const RI_MOUSE_BUTTON_4_UP: u16 = 0x0080;
const RI_MOUSE_BUTTON_5_DOWN: u16 = 0x0100;
const RI_MOUSE_BUTTON_5_UP: u16 = 0x0200;
const RI_MOUSE_WHEEL: u16 = 0x0400;
const RI_MOUSE_HWHEEL: u16 = 0x0800;
const RI_KEY_BREAK: u16 = 0x0001;
const RI_KEY_E0: u16 = 0x0002;

/// Bitmap 256 virtual-key global bebas-lock untuk hot-path `GetAsyncKeyState`/`GetKeyState`.
static GLOBAL_KEY_BITMAP: AtomicKeyBitmap = AtomicKeyBitmap::new();

struct User32State {
    registry: WindowRegistry,
    wayland: Option<WaylandConnection>,
    windows: Vec<(u64, Box<WaylandWindowHandle>)>,
    msg_queue: MessageQueue,
    key_state: KeyStateTable,
    kbd_bytes: [u8; 256],
    modifiers: ModifierFlags,
    hub: InputHub,
    has_cursor_pos: bool,
    locked_hwnd: u64,
    next_cursor_handle: u64,
    custom_cursors: std::collections::HashMap<u64, CursorRecord>,
    last_synced_cursor: Option<(u64, bool, u32)>,
    cursor_pos: PointLayout,
    last_msg_pos: PointLayout,
    last_msg_time: u32,
    active_hwnd: u64,
    focus_hwnd: u64,
    capture_hwnd: u64,
    message_only_hwnds: Vec<u64>,
    child_hwnds: Vec<u64>,
    dc_windows: Vec<(u64, u64)>,
    next_dc_handle: u64,
    hwnd_owner_tids: Vec<(u64, u32)>,
    thread_queues: Vec<(u32, MessageQueue)>,
    timers: Vec<Win32Timer>,
    next_timer_id: u64,
    dev_notifications: Vec<(u64, u64, [u8; 16], bool)>,
    next_dev_notif_handle: u64,
}

impl User32State {
    fn new_empty() -> Self {
        Self {
            registry: WindowRegistry::new(),
            wayland: None,
            windows: Vec::new(),
            msg_queue: MessageQueue::new(),
            key_state: KeyStateTable::new(),
            kbd_bytes: [0u8; 256],
            modifiers: ModifierFlags::default(),
            hub: InputHub::new(),
            has_cursor_pos: false,
            locked_hwnd: 0,
            next_cursor_handle: CUSTOM_CURSOR_HANDLE_BASE,
            custom_cursors: std::collections::HashMap::new(),
            last_synced_cursor: None,
            cursor_pos: PointLayout::default(),
            last_msg_pos: PointLayout::default(),
            last_msg_time: 0,
            active_hwnd: 0,
            focus_hwnd: 0,
            capture_hwnd: 0,
            message_only_hwnds: Vec::new(),
            child_hwnds: Vec::new(),
            dc_windows: Vec::new(),
            next_dc_handle: DC_HANDLE_BASE,
            hwnd_owner_tids: Vec::new(),
            thread_queues: Vec::new(),
            timers: Vec::new(),
            next_timer_id: 1,
            dev_notifications: Vec::new(),
            next_dev_notif_handle: 0x5D4E_0000_0000_0001,
        }
    }

    fn push_msg_coalesced(&mut self, hwnd: u64, msg: MsgLayout) {
        if let Some(tid) = self.owner_tid_for_hwnd(hwnd) {
            self.queue_for_tid_mut(tid).push_or_coalesce_mousemove(msg);
        } else {
            self.msg_queue.push_or_coalesce_mousemove(msg);
        }
        MSG_WAKE_CV.notify_all();
    }

    fn owner_tid_for_hwnd(&self, hwnd: u64) -> Option<u32> {
        if hwnd == 0 {
            return None;
        }
        self.hwnd_owner_tids
            .iter()
            .rev()
            .find_map(|&(h, tid)| if h == hwnd { Some(tid) } else { None })
    }

    fn queue_for_tid_mut(&mut self, tid: u32) -> &mut MessageQueue {
        if let Some(pos) = self.thread_queues.iter().position(|(t, _)| *t == tid) {
            return &mut self.thread_queues[pos].1;
        }
        self.thread_queues.push((tid, MessageQueue::new()));
        let last = self.thread_queues.len().saturating_sub(1);
        &mut self.thread_queues[last].1
    }

    fn queue_for_tid(&self, tid: u32) -> Option<&MessageQueue> {
        self.thread_queues
            .iter()
            .find(|(t, _)| *t == tid)
            .map(|(_, q)| q)
    }

    fn push_msg_for_hwnd(&mut self, hwnd: u64, msg: MsgLayout) {
        if let Some(tid) = self.owner_tid_for_hwnd(hwnd) {
            self.queue_for_tid_mut(tid).push(msg);
        } else {
            self.msg_queue.push(msg);
        }
    }

    fn has_pending_msg_for_tid(&self, tid: u32) -> bool {
        if self.queue_for_tid(tid).is_some_and(|q| !q.is_empty()) {
            return true;
        }
        self.hwnd_owner_tids.is_empty() && !self.msg_queue.is_empty()
    }

    fn pump_expired_timers_for_tid(&mut self, tid: u32) {
        let now = std::time::Instant::now();
        let mut fired: Vec<(u64, u64, u64)> = Vec::new();
        for timer in &mut self.timers {
            if timer.owner_tid == tid && now >= timer.next_fire {
                timer.next_fire = now + std::time::Duration::from_millis(u64::from(timer.elapse_ms));
                fired.push((timer.hwnd, timer.id_event, timer.timer_proc));
            }
        }
        if fired.is_empty() {
            return;
        }
        let pt = self.cursor_pos;
        let time = self.last_msg_time;
        let queue = self.queue_for_tid_mut(tid);
        for (hwnd, id_event, timer_proc) in fired {
            queue.push(MsgLayout {
                hwnd,
                message: WM_TIMER,
                padding0: 0,
                w_param: id_event,
                l_param: timer_proc.cast_signed(),
                time,
                pt,
                padding1: 0,
            });
        }
    }

    fn next_timer_wait_for_tid(&self, tid: u32) -> Option<std::time::Duration> {
        let now = std::time::Instant::now();
        self.timers
            .iter()
            .filter(|t| t.owner_tid == tid)
            .map(|t| t.next_fire.saturating_duration_since(now))
            .min()
    }

    #[cfg(test)]
    fn new_for_test() -> Self {
        Self::new_empty()
    }
}

static USER32_STATE: OnceLock<Mutex<User32State>> = OnceLock::new();
static MSG_WAKE_CV: Condvar = Condvar::new();
static NEXT_NATIVE_ID: AtomicU64 = AtomicU64::new(1);

fn state_lock() -> &'static Mutex<User32State> {
    USER32_STATE.get_or_init(|| Mutex::new(User32State::new_empty()))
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
fn ensure_wayland_window_for_hwnd(
    guard: &mut User32State,
    hwnd: u64,
) -> Option<(*mut u8, *mut u8)> {
    if guard.message_only_hwnds.contains(&hwnd) || guard.child_hwnds.contains(&hwnd) {
        return None;
    }
    if let Some(native_id) = lookup_native_window_id(&guard.registry, hwnd)
        && native_id != 0
        && let Some((_, wl_win)) = guard.windows.iter().find(|(id, _)| *id == native_id)
    {
        return Some((wl_win.display, wl_win.surface));
    }
    let (title_utf8, w, h) = {
        let rec = guard.registry.get(WindowHandle(hwnd))?;
        let title_utf8 = wide_to_utf8_string(&rec.title);
        let w = rec.client_rect.right.saturating_sub(rec.client_rect.left);
        let h = rec.client_rect.bottom.saturating_sub(rec.client_rect.top);
        (title_utf8, w, h)
    };
    if w <= 1 || h <= 1 {
        return None;
    }
    let wl_win = ensure_wayland(guard)
        .and_then(|conn| conn.create_window(&title_utf8, w, h))
        .ok()?;
    let native_id = NEXT_NATIVE_ID.fetch_add(1, Ordering::Relaxed);
    let ptrs = (wl_win.display, wl_win.surface);
    if let Some(rec) = guard.registry.get_mut(WindowHandle(hwnd)) {
        rec.native_handle = native_id;
    } else {
        if let Some(conn) = guard.wayland.as_mut() {
            let _ = conn.dispatch_pending();
            conn.destroy_window(wl_win);
        }
        return None;
    }
    guard.windows.push((native_id, wl_win));
    guard.active_hwnd = hwnd;
    guard.focus_hwnd = hwnd;
    Some(ptrs)
}

pub fn lookup_wayland_window_ptrs(hwnd: u64) -> Option<(*mut u8, *mut u8)> {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    ensure_wayland_window_for_hwnd(&mut guard, hwnd)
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

extern "win64" fn user32_create_window_ex_w(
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

fn deliver_window_activation_messages(wnd_proc: u64, hwnd: u64, w: i32, h: i32) {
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

extern "win64" fn user32_def_window_proc_w(
    _hwnd: u64,
    msg: u32,
    _wparam: u64,
    _lparam: i64,
) -> i64 {
    let ret = i64::from(msg == WM_NCCREATE);
    linux_host::trace_named_call("user32.dll", "DefWindowProcW", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn user32_destroy_window(hwnd: u64) -> i32 {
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
extern "win64" fn user32_system_parameters_info_w(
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

extern "win64" fn user32_get_class_name_w(hwnd: u64, buf: *mut u16, max_count: i32) -> i32 {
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

extern "win64" fn user32_get_class_name_a(hwnd: u64, buf: *mut u8, max_count: i32) -> i32 {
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

extern "win64" fn user32_enum_thread_windows(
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

extern "win64" fn user32_send_message_callback_w(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
    callback: Option<extern "win64" fn(u64, u32, u64, i64)>,
    data: u64,
) -> i32 {
    let result = user32_send_message_w(hwnd, msg, w_param, l_param);
    if let Some(cb) = callback {
        cb(hwnd, msg, data, result);
    }
    1
}

fn parse_format_uint(bytes: &[u8], idx: &mut usize) -> usize {
    let mut val = 0usize;
    while *idx < bytes.len() && bytes[*idx].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(usize::from(bytes[*idx] - b'0'))
            .min(1024);
        *idx += 1;
    }
    val
}

fn push_padded_field(
    out: &mut Vec<u8>,
    prefix: &[u8],
    body: &[u8],
    width: usize,
    left_align: bool,
    zero_pad: bool,
) {
    let content_len = prefix.len().saturating_add(body.len());
    let pad = width.saturating_sub(content_len);
    if left_align {
        out.extend_from_slice(prefix);
        out.extend_from_slice(body);
        for _ in 0..pad {
            out.push(b' ');
        }
    } else if zero_pad {
        out.extend_from_slice(prefix);
        for _ in 0..pad {
            out.push(b'0');
        }
        out.extend_from_slice(body);
    } else {
        for _ in 0..pad {
            out.push(b' ');
        }
        out.extend_from_slice(prefix);
        out.extend_from_slice(body);
    }
}

extern "win64" fn user32_wvsprintf_a(
    out_buf: *mut u8,
    fmt_ptr: *const u8,
    args_ptr: *const u64,
) -> i32 {
    if out_buf.is_null() || fmt_ptr.is_null() {
        return 0;
    }
    let fmt_str = read_ansi_lossy(fmt_ptr, 1024);
    let fmt = fmt_str.as_bytes();
    let mut out = Vec::<u8>::with_capacity(fmt.len().saturating_add(32));
    let mut idx = 0usize;
    let mut arg_idx = 0usize;
    while idx < fmt.len() && out.len() < 1023 {
        if fmt[idx] == b'%' && idx + 1 < fmt.len() {
            idx += 1;
            if fmt[idx] == b'%' {
                out.push(b'%');
                idx += 1;
                continue;
            }
            let mut left_align = false;
            let mut force_sign = false;
            let mut space_sign = false;
            let mut alt_form = false;
            let mut zero_pad = false;
            while idx < fmt.len() {
                match fmt[idx] {
                    b'-' => left_align = true,
                    b'+' => force_sign = true,
                    b' ' => space_sign = true,
                    b'#' => alt_form = true,
                    b'0' => zero_pad = true,
                    _ => break,
                }
                idx += 1;
            }
            let width = parse_format_uint(fmt, &mut idx);
            let precision = if idx < fmt.len() && fmt[idx] == b'.' {
                idx += 1;
                Some(parse_format_uint(fmt, &mut idx))
            } else {
                None
            };
            let mut is_wide_int = false;
            if idx < fmt.len() {
                if fmt[idx] == b'I'
                    && idx + 2 < fmt.len()
                    && fmt[idx + 1] == b'6'
                    && fmt[idx + 2] == b'4'
                {
                    is_wide_int = true;
                    idx += 3;
                } else if fmt[idx] == b'l' {
                    if idx + 1 < fmt.len() && fmt[idx + 1] == b'l' {
                        is_wide_int = true;
                        idx += 2;
                    } else {
                        // Windows x64 `long` is 32-bit; `val` is still read from a 64-bit slot.
                        idx += 1;
                    }
                } else if fmt[idx] == b'h' {
                    idx += 1;
                }
            }
            if idx >= fmt.len() {
                break;
            }
            let spec = fmt[idx];
            if spec == b'%' {
                out.push(b'%');
                idx += 1;
                continue;
            }
            let val = if args_ptr.is_null() {
                0u64
            } else {
                // SAFETY: Mengambil argumen variadik 64-bit berurutan dari slot `va_list`.
                let v = unsafe { args_ptr.add(arg_idx).read_unaligned() };
                arg_idx += 1;
                v
            };
            match spec {
                b'd' | b'i' => {
                    let signed = if is_wide_int {
                        val.cast_signed()
                    } else {
                        i64::from(
                            u32::try_from(val & 0xFFFF_FFFF)
                                .unwrap_or(0)
                                .cast_signed(),
                        )
                    };
                    let (prefix, mag) = if signed < 0 {
                        (&b"-"[..], signed.unsigned_abs())
                    } else if force_sign {
                        (&b"+"[..], signed.unsigned_abs())
                    } else if space_sign {
                        (&b" "[..], signed.unsigned_abs())
                    } else {
                        (&b""[..], signed.unsigned_abs())
                    };
                    let body = format!("{mag}");
                    push_padded_field(
                        &mut out,
                        prefix,
                        body.as_bytes(),
                        width,
                        left_align,
                        zero_pad && precision.is_none(),
                    );
                }
                b'u' => {
                    let mag = if is_wide_int { val } else { val & 0xFFFF_FFFF };
                    let body = format!("{mag}");
                    push_padded_field(
                        &mut out,
                        b"",
                        body.as_bytes(),
                        width,
                        left_align,
                        zero_pad && precision.is_none(),
                    );
                }
                b'x' | b'X' => {
                    let mag = if is_wide_int { val } else { val & 0xFFFF_FFFF };
                    let body = if spec == b'x' {
                        format!("{mag:x}")
                    } else {
                        format!("{mag:X}")
                    };
                    let prefix = if alt_form && mag != 0 {
                        if spec == b'x' { &b"0x"[..] } else { &b"0X"[..] }
                    } else {
                        &b""[..]
                    };
                    push_padded_field(
                        &mut out,
                        prefix,
                        body.as_bytes(),
                        width,
                        left_align,
                        zero_pad && precision.is_none(),
                    );
                }
                b'p' => {
                    let body = format!("{val:016x}");
                    push_padded_field(&mut out, b"", body.as_bytes(), width, left_align, false);
                }
                b's' => {
                    let sp =
                        core::ptr::with_exposed_provenance::<u8>(usize::try_from(val).unwrap_or(0));
                    let s = if sp.is_null() {
                        String::new()
                    } else {
                        read_ansi_lossy(sp, 512)
                    };
                    let slice = match precision {
                        Some(p) => &s.as_bytes()[..s.len().min(p)],
                        None => s.as_bytes(),
                    };
                    push_padded_field(&mut out, b"", slice, width, left_align, false);
                }
                b'c' => {
                    let ch = [u8::try_from(val & 0xFF).unwrap_or(b'?')];
                    push_padded_field(&mut out, b"", &ch, width, left_align, false);
                }
                other => {
                    out.push(b'%');
                    out.push(other);
                }
            }
            idx += 1;
        } else {
            out.push(fmt[idx]);
            idx += 1;
        }
    }
    let write_len = out.len().min(1023);
    // SAFETY: `out_buf` writable hingga `write_len + 1` byte (batas dokumen `wvsprintfA` 1024 byte).
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), out_buf, write_len);
        *out_buf.add(write_len) = 0;
    }
    i32::try_from(write_len).unwrap_or(0)
}

pub fn resolve_user32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if let Some(raw) = resolve_user32_wave3b(name) {
        return Some(VirtualAddress::new(u64::try_from(raw).ok()?));
    }
    let id = SymbolRegistry::graphics_base().resolve("user32.dll", name)?;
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

/// KeyMapping - Pemetaan satu tombol Linux evdev ke virtual-key Win32 dan scan code AT Set 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeyMapping {
    vk: u8,
    scan_code: u8,
    extended: bool,
}

#[derive(Clone, Copy)]
struct KeyTableEntry {
    evdev: u32,
    vk: u8,
    scan_code: u8,
    extended: bool,
    unshifted: Option<u8>,
    shifted: Option<u8>,
}

const fn km(evdev: u32, vk: u8, scan_code: u8, extended: bool) -> KeyTableEntry {
    KeyTableEntry {
        evdev,
        vk,
        scan_code,
        extended,
        unshifted: None,
        shifted: None,
    }
}

const fn kc(evdev: u32, vk: u8, scan_code: u8, unshifted: u8, shifted: u8) -> KeyTableEntry {
    KeyTableEntry {
        evdev,
        vk,
        scan_code,
        extended: false,
        unshifted: Some(unshifted),
        shifted: Some(shifted),
    }
}

/// KEY_MAPPINGS - Tabel tunggal Linux evdev ↔ Win32 VK ↔ AT Set 1 scan code ↔ karakter US QWERTY.
const KEY_MAPPINGS: &[KeyTableEntry] = &[
    km(1, 0x1B, 0x01, false), // ESC
    kc(2, b'1', 0x02, b'1', b'!'),
    kc(3, b'2', 0x03, b'2', b'@'),
    kc(4, b'3', 0x04, b'3', b'#'),
    kc(5, b'4', 0x05, b'4', b'$'),
    kc(6, b'5', 0x06, b'5', b'%'),
    kc(7, b'6', 0x07, b'6', b'^'),
    kc(8, b'7', 0x08, b'7', b'&'),
    kc(9, b'8', 0x09, b'8', b'*'),
    kc(10, b'9', 0x0A, b'9', b'('),
    kc(11, b'0', 0x0B, b'0', b')'),
    kc(12, 0xBD, 0x0C, b'-', b'_'),  // VK_OEM_MINUS
    kc(13, 0xBB, 0x0D, b'=', b'+'),  // VK_OEM_PLUS
    kc(14, 0x08, 0x0E, 0x08, 0x08),  // Backspace
    kc(15, 0x09, 0x0F, b'\t', b'\t'), // Tab
    kc(16, b'Q', 0x10, b'q', b'Q'),
    kc(17, b'W', 0x11, b'w', b'W'),
    kc(18, b'E', 0x12, b'e', b'E'),
    kc(19, b'R', 0x13, b'r', b'R'),
    kc(20, b'T', 0x14, b't', b'T'),
    kc(21, b'Y', 0x15, b'y', b'Y'),
    kc(22, b'U', 0x16, b'u', b'U'),
    kc(23, b'I', 0x17, b'i', b'I'),
    kc(24, b'O', 0x18, b'o', b'O'),
    kc(25, b'P', 0x19, b'p', b'P'),
    kc(26, 0xDB, 0x1A, b'[', b'{'),  // VK_OEM_4
    kc(27, 0xDD, 0x1B, b']', b'}'),  // VK_OEM_6
    kc(28, 0x0D, 0x1C, b'\r', b'\r'), // Enter
    km(29, 0xA2, 0x1D, false),       // LCtrl (VK_LCONTROL)
    kc(30, b'A', 0x1E, b'a', b'A'),
    kc(31, b'S', 0x1F, b's', b'S'),
    kc(32, b'D', 0x20, b'd', b'D'),
    kc(33, b'F', 0x21, b'f', b'F'),
    kc(34, b'G', 0x22, b'g', b'G'),
    kc(35, b'H', 0x23, b'h', b'H'),
    kc(36, b'J', 0x24, b'j', b'J'),
    kc(37, b'K', 0x25, b'k', b'K'),
    kc(38, b'L', 0x26, b'l', b'L'),
    kc(39, 0xBA, 0x27, b';', b':'),  // VK_OEM_1
    kc(40, 0xDE, 0x28, b'\'', b'"'), // VK_OEM_7
    kc(41, 0xC0, 0x29, b'`', b'~'),  // VK_OEM_3
    km(42, 0xA0, 0x2A, false),       // LShift (VK_LSHIFT)
    kc(43, 0xDC, 0x2B, b'\\', b'|'), // VK_OEM_5
    kc(44, b'Z', 0x2C, b'z', b'Z'),
    kc(45, b'X', 0x2D, b'x', b'X'),
    kc(46, b'C', 0x2E, b'c', b'C'),
    kc(47, b'V', 0x2F, b'v', b'V'),
    kc(48, b'B', 0x30, b'b', b'B'),
    kc(49, b'N', 0x31, b'n', b'N'),
    kc(50, b'M', 0x32, b'm', b'M'),
    kc(51, 0xBC, 0x33, b',', b'<'),  // VK_OEM_COMMA
    kc(52, 0xBE, 0x34, b'.', b'>'),  // VK_OEM_PERIOD
    kc(53, 0xBF, 0x35, b'/', b'?'),  // VK_OEM_2
    km(54, 0xA1, 0x36, false),       // RShift (VK_RSHIFT)
    kc(55, 0x6A, 0x37, b'*', b'*'),  // Numpad *
    km(56, 0xA4, 0x38, false),       // LAlt (VK_LMENU)
    kc(57, 0x20, 0x39, b' ', b' '),  // Space
    km(58, 0x14, 0x3A, false),       // CapsLock
    km(59, 0x70, 0x3B, false),       // F1
    km(60, 0x71, 0x3C, false),       // F2
    km(61, 0x72, 0x3D, false),       // F3
    km(62, 0x73, 0x3E, false),       // F4
    km(63, 0x74, 0x3F, false),       // F5
    km(64, 0x75, 0x40, false),       // F6
    km(65, 0x76, 0x41, false),       // F7
    km(66, 0x77, 0x42, false),       // F8
    km(67, 0x78, 0x43, false),       // F9
    km(68, 0x79, 0x44, false),       // F10
    km(69, 0x90, 0x45, false),       // NumLock
    km(70, 0x91, 0x46, false),       // ScrollLock
    kc(71, 0x67, 0x47, b'7', b'7'),  // Numpad 7
    kc(72, 0x68, 0x48, b'8', b'8'),  // Numpad 8
    kc(73, 0x69, 0x49, b'9', b'9'),  // Numpad 9
    kc(74, 0x6D, 0x4A, b'-', b'-'),  // Numpad -
    kc(75, 0x64, 0x4B, b'4', b'4'),  // Numpad 4
    kc(76, 0x65, 0x4C, b'5', b'5'),  // Numpad 5
    kc(77, 0x66, 0x4D, b'6', b'6'),  // Numpad 6
    kc(78, 0x6B, 0x4E, b'+', b'+'),  // Numpad +
    kc(79, 0x61, 0x4F, b'1', b'1'),  // Numpad 1
    kc(80, 0x62, 0x50, b'2', b'2'),  // Numpad 2
    kc(81, 0x63, 0x51, b'3', b'3'),  // Numpad 3
    kc(82, 0x60, 0x52, b'0', b'0'),  // Numpad 0
    kc(83, 0x6E, 0x53, b'.', b'.'),  // Numpad .
    kc(86, 0xE2, 0x56, b'\\', b'|'), // ISO 102nd (VK_OEM_102)
    km(87, 0x7A, 0x57, false),       // F11
    km(88, 0x7B, 0x58, false),       // F12
    kc(96, 0x0D, 0x1C, b'\r', b'\r'), // Numpad Enter (extended)
    km(97, 0xA3, 0x1D, true),        // RCtrl (VK_RCONTROL)
    kc(98, 0x6F, 0x35, b'/', b'/'),  // Numpad /
    km(100, 0xA5, 0x38, true),       // RAlt (VK_RMENU)
    km(102, 0x24, 0x47, true),       // Home
    km(103, 0x26, 0x48, true),       // Up
    km(104, 0x21, 0x49, true),       // PageUp
    km(105, 0x25, 0x4B, true),       // Left
    km(106, 0x27, 0x4D, true),       // Right
    km(107, 0x23, 0x4F, true),       // End
    km(108, 0x28, 0x50, true),       // Down
    km(109, 0x22, 0x51, true),       // PageDown
    km(110, 0x2D, 0x52, true),       // Insert
    km(111, 0x2E, 0x53, true),       // Delete
    km(125, 0x5B, 0x5B, true),       // LWin
    km(126, 0x5C, 0x5C, true),       // RWin
];

fn evdev_to_key_mapping(key: u32) -> Option<KeyMapping> {
    let entry = KEY_MAPPINGS.iter().find(|e| e.evdev == key)?;
    let extended = entry.extended || matches!(key, 96 | 98);
    Some(KeyMapping {
        vk: entry.vk,
        scan_code: entry.scan_code,
        extended,
    })
}

fn build_key_lparam(scan_code: u8, extended: bool, pressed: bool, prev_down: bool) -> i64 {
    let mut bits = 1u32 | (u32::from(scan_code) << 16);
    if extended {
        bits |= 1 << 24;
    }
    if prev_down || !pressed {
        bits |= 1 << 30;
    }
    if !pressed {
        bits |= 1 << 31;
    }
    i64::from(bits)
}

fn us_qwerty_char_for_entry(
    entry: &KeyTableEntry,
    shift: bool,
    caps_lock: bool,
    num_lock: bool,
) -> Option<u32> {
    let (lo, hi) = (entry.unshifted?, entry.shifted?);
    let ch = if entry.vk.is_ascii_uppercase() {
        if shift ^ caps_lock { hi } else { lo }
    } else if matches!(entry.vk, 0x60..=0x69 | 0x6E) {
        if num_lock ^ shift {
            lo
        } else {
            return None;
        }
    } else if shift {
        hi
    } else {
        lo
    };
    Some(u32::from(ch))
}

fn ctrl_control_char(vk: u8) -> Option<u32> {
    match vk {
        b'A'..=b'Z' => Some(u32::from(vk - 0x40)),
        0xDB => Some(0x1B), // Ctrl + [
        0xDC => Some(0x1C), // Ctrl + \
        0xDD => Some(0x1D), // Ctrl + ]
        b'6' => Some(0x1E), // Ctrl + 6
        0xBD => Some(0x1F), // Ctrl + -
        _ => None,
    }
}

fn resolve_wm_char(
    vk: u8,
    evdev_key: u32,
    key_text: XkbKeyText,
    mods: ModifierFlags,
) -> Option<u32> {
    // Ctrl tanpa Alt menghasilkan karakter kontrol (mis. Ctrl+A -> 0x01).
    // Pada layout non-US (mis. AZERTY), hormati karakter kontrol dari XKB bila `cp < 0x20`.
    // Saat Ctrl+Alt bersama (AltGr di layout Eropa), lanjutkan ke karakter teks XKB.
    if mods.ctrl && !mods.alt {
        if let XkbKeyText::Char(cp) = key_text
            && cp < 0x20
        {
            return Some(cp);
        }
        return ctrl_control_char(vk);
    }
    if mods.alt && !mods.ctrl {
        return None;
    }
    match key_text {
        XkbKeyText::Char(cp) => Some(cp),
        XkbKeyText::NoChar => None,
        XkbKeyText::NoKeymap => {
            let entry = KEY_MAPPINGS.iter().find(|e| e.evdev == evdev_key)?;
            us_qwerty_char_for_entry(entry, mods.shift, mods.caps_lock, mods.num_lock)
        }
    }
}

fn generic_modifier_vk(vk: u8) -> u8 {
    match vk {
        0xA0 | 0xA1 => 0x10,
        0xA2 | 0xA3 => 0x11,
        0xA4 | 0xA5 => 0x12,
        other => other,
    }
}

#[cfg(test)]
fn key_state_from_byte(byte: u8) -> i16 {
    let mut bits = 0u16;
    if (byte & 0x80) != 0 {
        bits |= 0x8000;
    }
    if (byte & 0x01) != 0 {
        bits |= 0x0001;
    }
    i16::from_ne_bytes(bits.to_ne_bytes())
}

fn set_single_vk(state: &mut User32State, vk: u8, pressed: bool) {
    let idx = usize::from(vk);
    let is_lock = matches!(vk, 0x14 | 0x90 | 0x91);
    if is_lock && pressed && (state.kbd_bytes[idx] & 0x80) == 0 {
        state.kbd_bytes[idx] ^= 0x01;
    }
    if pressed {
        state.kbd_bytes[idx] |= 0x80;
    } else {
        state.kbd_bytes[idx] &= !0x80;
    }
    state.key_state.set_key(vk, pressed);
}

fn set_vk_pressed(state: &mut User32State, vk: u8, pressed: bool) {
    set_single_vk(state, vk, pressed);
    match vk {
        0xA0 | 0xA1 => {
            let down = (state.kbd_bytes[0xA0] & 0x80) != 0 || (state.kbd_bytes[0xA1] & 0x80) != 0;
            set_single_vk(state, 0x10, down);
            state.modifiers.shift = down;
        }
        0xA2 | 0xA3 => {
            let down = (state.kbd_bytes[0xA2] & 0x80) != 0 || (state.kbd_bytes[0xA3] & 0x80) != 0;
            set_single_vk(state, 0x11, down);
            state.modifiers.ctrl = down;
        }
        0xA4 | 0xA5 => {
            let down = (state.kbd_bytes[0xA4] & 0x80) != 0 || (state.kbd_bytes[0xA5] & 0x80) != 0;
            set_single_vk(state, 0x12, down);
            state.modifiers.alt = down;
        }
        0x14 => state.modifiers.caps_lock = (state.kbd_bytes[0x14] & 0x01) != 0,
        0x90 => state.modifiers.num_lock = (state.kbd_bytes[0x90] & 0x01) != 0,
        _ => {}
    }
}

fn sync_modifiers_to_state(state: &mut User32State, mods: ModifierFlags) {
    state.modifiers = mods;
    set_single_vk(state, 0x10, mods.shift);
    if !mods.shift {
        set_single_vk(state, 0xA0, false);
        set_single_vk(state, 0xA1, false);
    }
    set_single_vk(state, 0x11, mods.ctrl);
    if !mods.ctrl {
        set_single_vk(state, 0xA2, false);
        set_single_vk(state, 0xA3, false);
    }
    set_single_vk(state, 0x12, mods.alt);
    if !mods.alt {
        set_single_vk(state, 0xA4, false);
        set_single_vk(state, 0xA5, false);
    }
    if mods.caps_lock {
        state.kbd_bytes[0x14] |= 0x01;
    } else {
        state.kbd_bytes[0x14] &= !0x01;
    }
    if mods.num_lock {
        state.kbd_bytes[0x90] |= 0x01;
    } else {
        state.kbd_bytes[0x90] &= !0x01;
    }
}

/// copy_keyboard_state - Menyalin snapshot 256 byte `GetKeyboardState` dari `User32State`.
///
/// # Parameters
/// - `out_buf`: Buffer tujuan 256 byte.
pub(crate) fn copy_keyboard_state(out_buf: &mut [u8; 256]) {
    GLOBAL_KEY_BITMAP.copy_to_256(out_buf);
}

fn sync_global_key_bitmap(state: &User32State) {
    for (idx, &byte) in state.kbd_bytes.iter().enumerate() {
        if let Ok(vk) = u8::try_from(idx) {
            GLOBAL_KEY_BITMAP.sync_byte(vk, byte);
        }
    }
}

/// apply_keyboard_state - Memperbarui status 256 tombol `SetKeyboardState` dan `KeyStateTable`.
///
/// # Parameters
/// - `in_buf`: Snapshot status tombol baru 256 byte.
pub(crate) fn apply_keyboard_state(in_buf: &[u8; 256]) {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.kbd_bytes.copy_from_slice(in_buf);
    for (idx, &byte) in in_buf.iter().enumerate() {
        if let Ok(vk) = u8::try_from(idx) {
            guard.key_state.set_key(vk, (byte & 0x80) != 0);
        }
    }
    guard.modifiers = ModifierFlags {
        shift: (in_buf[0x10] & 0x80) != 0
            || (in_buf[0xA0] & 0x80) != 0
            || (in_buf[0xA1] & 0x80) != 0,
        ctrl: (in_buf[0x11] & 0x80) != 0
            || (in_buf[0xA2] & 0x80) != 0
            || (in_buf[0xA3] & 0x80) != 0,
        alt: (in_buf[0x12] & 0x80) != 0
            || (in_buf[0xA4] & 0x80) != 0
            || (in_buf[0xA5] & 0x80) != 0,
        caps_lock: (in_buf[0x14] & 0x01) != 0,
        num_lock: (in_buf[0x90] & 0x01) != 0,
    };
    sync_global_key_bitmap(&guard);
}

/// map_virtual_key - Implementasi bersama `MapVirtualKeyA/W/ExW` untuk tipe `MAPVK_*` 0..=3.
///
/// # Parameters
/// - `code`: Kode sumber (VK atau scan code).
/// - `map_type`: `0 = VK_TO_VSC`, `1 = VSC_TO_VK`, `2 = VK_TO_CHAR`, `3 = VSC_TO_VK_EX`.
///
/// # Returns
/// Hasil pemetaan, atau `0` bila tidak ditemukan.
pub(crate) fn map_virtual_key(code: u32, map_type: u32) -> u32 {
    let Ok(code_u8) = u8::try_from(code) else {
        return 0;
    };
    let normalize_generic = |vk: u8| -> u8 {
        match vk {
            0xA0 | 0xA1 => 0x10,
            0xA2 | 0xA3 => 0x11,
            0xA4 | 0xA5 => 0x12,
            other => other,
        }
    };
    match map_type {
        // MAPVK_VK_TO_VSC
        0 => KEY_MAPPINGS
            .iter()
            .find(|e| e.vk == code_u8)
            .or_else(|| {
                let target = match code_u8 {
                    0x10 => 0xA0,
                    0x11 => 0xA2,
                    0x12 => 0xA4,
                    _ => return None,
                };
                KEY_MAPPINGS.iter().find(|e| e.vk == target)
            })
            .map_or(0, |e| u32::from(e.scan_code)),
        // MAPVK_VSC_TO_VK
        1 => KEY_MAPPINGS
            .iter()
            .find(|e| e.scan_code == code_u8 && !e.extended)
            .map_or(0, |e| u32::from(normalize_generic(e.vk))),
        // MAPVK_VK_TO_CHAR
        2 => {
            if code_u8.is_ascii_uppercase() || code_u8.is_ascii_digit() {
                return u32::from(code_u8);
            }
            KEY_MAPPINGS
                .iter()
                .find(|e| e.vk == code_u8)
                .and_then(|e| e.unshifted)
                .map_or(0, u32::from)
        }
        // MAPVK_VSC_TO_VK_EX
        3 => KEY_MAPPINGS
            .iter()
            .find(|e| e.scan_code == code_u8 && !e.extended)
            .map_or(0, |e| u32::from(e.vk)),
        _ => 0,
    }
}

/// translate_vk_to_unicode - Implementasi `ToUnicodeEx` berbasis tabel US QWERTY + modifier aktif.
///
/// # Parameters
/// - `vk`: Kode virtual-key Win32.
/// - `key_state_ptr`: Pointer opsional array 256 byte `GetKeyboardState`.
/// - `out_buf`: Buffer keluaran UTF-16.
/// - `out_cap`: Kapasitas buffer keluaran dalam unit `u16`.
///
/// # Returns
/// Jumlah unit UTF-16 yang ditulis (`0` bila tidak ada karakter atau argumen tidak valid).
pub(crate) fn translate_vk_to_unicode(
    vk: u32,
    key_state_ptr: *const u8,
    out_buf: *mut u16,
    out_cap: i32,
) -> i32 {
    if out_buf.is_null() || out_cap <= 0 {
        return 0;
    }
    let Ok(vk_u8) = u8::try_from(vk) else {
        return 0;
    };
    let mut ks = [0u8; 256];
    if !key_state_ptr.is_null() {
        // SAFETY: Kontrak `ToUnicodeEx` menjamin `key_state_ptr` readable 256 byte.
        unsafe { core::ptr::copy_nonoverlapping(key_state_ptr, ks.as_mut_ptr(), 256) };
    } else {
        copy_keyboard_state(&mut ks);
    }
    let mods = ModifierFlags {
        shift: (ks[0x10] & 0x80) != 0 || (ks[0xA0] & 0x80) != 0 || (ks[0xA1] & 0x80) != 0,
        ctrl: (ks[0x11] & 0x80) != 0 || (ks[0xA2] & 0x80) != 0 || (ks[0xA3] & 0x80) != 0,
        alt: (ks[0x12] & 0x80) != 0 || (ks[0xA4] & 0x80) != 0 || (ks[0xA5] & 0x80) != 0,
        caps_lock: (ks[0x14] & 0x01) != 0,
        num_lock: (ks[0x90] & 0x01) != 0,
    };
    let ch_opt = if mods.ctrl && !mods.alt {
        ctrl_control_char(vk_u8)
    } else if mods.alt && !mods.ctrl {
        None
    } else {
        KEY_MAPPINGS
            .iter()
            .find(|e| e.vk == vk_u8)
            .and_then(|e| us_qwerty_char_for_entry(e, mods.shift, mods.caps_lock, mods.num_lock))
    };
    let Some(cp) = ch_opt else {
        return 0;
    };
    let Some(ch) = char::from_u32(cp) else {
        return 0;
    };
    let mut encoded = [0u16; 2];
    let units = ch.encode_utf16(&mut encoded);
    let Ok(cap) = usize::try_from(out_cap) else {
        return 0;
    };
    if units.len() > cap {
        return 0;
    }
    // SAFETY: `out_buf` non-null dan writable minimal `out_cap >= units.len()` unit `u16`.
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), out_buf, units.len()) };
    i32::try_from(units.len()).unwrap_or(0)
}

extern "win64" fn user32_map_virtual_key_a(code: u32, map_type: u32) -> u32 {
    map_virtual_key(code, map_type)
}

fn pick_primary_hwnd(state: &User32State) -> u64 {
    let has_any_window = state.registry.foreground_window().is_some();
    if state.focus_hwnd != 0
        && (!has_any_window || state.registry.is_window(WindowHandle(state.focus_hwnd)))
    {
        state.focus_hwnd
    } else if state.active_hwnd != 0
        && (!has_any_window || state.registry.is_window(WindowHandle(state.active_hwnd)))
    {
        state.active_hwnd
    } else {
        state.registry.foreground_window().map(|h| h.0).unwrap_or(0)
    }
}

fn current_mouse_wparam(state: &User32State) -> u64 {
    let mut flags = 0u64;
    if (state.kbd_bytes[0x01] & 0x80) != 0 {
        flags |= 0x0001; // MK_LBUTTON
    }
    if (state.kbd_bytes[0x02] & 0x80) != 0 {
        flags |= 0x0002; // MK_RBUTTON
    }
    if state.modifiers.shift {
        flags |= 0x0004; // MK_SHIFT
    }
    if state.modifiers.ctrl {
        flags |= 0x0008; // MK_CONTROL
    }
    if (state.kbd_bytes[0x04] & 0x80) != 0 {
        flags |= 0x0010; // MK_MBUTTON
    }
    if (state.kbd_bytes[0x05] & 0x80) != 0 {
        flags |= 0x0020; // MK_XBUTTON1
    }
    if (state.kbd_bytes[0x06] & 0x80) != 0 {
        flags |= 0x0040; // MK_XBUTTON2
    }
    flags
}

fn push_raw_packet(state: &mut User32State, target_hwnd: u64, pkt: RawInputPacket, time_ms: u32) {
    let reg_target = state.hub.target_hwnd_for_packet(&pkt);
    let dest_hwnd = if reg_target != 0 {
        reg_target
    } else {
        target_hwnd
    };
    let focused = state.focus_hwnd == 0 || state.focus_hwnd == dest_hwnd;
    if let Some((hraw, wp)) = state.hub.push_raw_packet(pkt, focused) {
        let pt = state.cursor_pos;
        state.push_msg_for_hwnd(
            dest_hwnd,
            MsgLayout {
                hwnd: dest_hwnd,
                message: WM_INPUT,
                padding0: 0,
                w_param: wp,
                l_param: i64::from_ne_bytes(hraw.to_ne_bytes()),
                time: time_ms,
                pt,
                padding1: 0,
            },
        );
    }
}

fn should_hide_wayland_cursor(state: &User32State) -> bool {
    state.hub.pointer_fsm.should_hide_os_cursor()
}

fn should_sync_cursor(prev: Option<(u64, bool, u32)>, next: (u64, bool, u32)) -> bool {
    prev != Some(next)
}

fn sync_active_cursor_to_wayland(state: &mut User32State) {
    let hcur = state.hub.pointer_fsm.current_cursor();
    let hide = should_hide_wayland_cursor(state);
    let scale_120 = primary_window_scale_120(state);
    let next = (hcur, hide, scale_120);
    if !should_sync_cursor(state.last_synced_cursor, next) {
        return;
    }
    state.last_synced_cursor = Some(next);
    if let Some(conn) = state.wayland.as_mut() {
        if hide {
            conn.set_cursor_hidden(true);
        } else {
            match state.custom_cursors.get(&hcur) {
                Some(CursorRecord::Custom(cur)) => {
                    conn.set_custom_cursor_argb8888(
                        cur.hash_fnv1a,
                        cur.width,
                        cur.height,
                        cur.hotspot_x,
                        cur.hotspot_y,
                        &cur.pixels_argb8888,
                        scale_120,
                    );
                }
                Some(CursorRecord::System(shape)) => {
                    conn.set_system_cursor_shape(*shape);
                }
                None => {
                    let shape = system_shape_for_handle(hcur)
                        .unwrap_or(crate::backend::wayland::protocol::WP_CURSOR_SHAPE_DEFAULT);
                    conn.set_system_cursor_shape(shape);
                }
            }
        }
    }
}

fn primary_window_scale_120(state: &User32State) -> u32 {
    let hwnd = pick_primary_hwnd(state);
    if let Some(nid) = lookup_native_window_id(&state.registry, hwnd)
        && let Some((_, wl_win)) = state.windows.iter().find(|(id, _)| *id == nid)
    {
        return wl_win.scale_120().raw().max(1);
    }
    120
}

fn sync_wayland_cursor_visibility(state: &mut User32State) {
    sync_active_cursor_to_wayland(state);
}

fn sync_pointer_constraint_to_wayland(state: &mut User32State, hwnd: u64) {
    let mode = state.hub.pointer_fsm.mode();
    let native_id = state
        .registry
        .get(WindowHandle(hwnd))
        .map(|rec| rec.native_handle);
    if let Some(nid) = native_id
        && let Some(conn) = state.wayland.as_mut()
        && let Some((_, wl_win)) = state.windows.iter().find(|(id, _)| *id == nid)
    {
        let scale = wl_win.scale_120().raw().max(1);
        let hint = (
            f64::from(state.cursor_pos.x) * 120.0 / f64::from(scale),
            f64::from(state.cursor_pos.y) * 120.0 / f64::from(scale),
        );
        let _ = conn.apply_pointer_constraint(wl_win, mode, Some(hint));
    }
    state.locked_hwnd = if matches!(mode, PointerConstraintMode::Free) {
        0
    } else {
        hwnd
    };
    sync_wayland_cursor_visibility(state);
}

fn unlock_pointer_state(state: &mut User32State) {
    if let Some(conn) = state.wayland.as_mut() {
        conn.unlock_pointer();
    }
    state.hub.pointer_fsm.on_focus_lost();
    state.locked_hwnd = 0;
    sync_wayland_cursor_visibility(state);
}

fn release_pointer_lock_for_hwnd(state: &mut User32State, hwnd: u64) {
    if state.locked_hwnd == hwnd {
        state.hub.pointer_fsm.on_window_destroyed();
        unlock_pointer_state(state);
    }
}

/// primary_output_dimensions - Mengembalikan resolusi fisik monitor utama dari Wayland (fallback `1920x1080`).
pub(crate) fn primary_output_dimensions() -> (i32, i32) {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .wayland
        .as_ref()
        .map_or((1920, 1080), WaylandConnection::output_dimensions)
}

fn map_logical_pointer_to_client(
    x: f64,
    y: f64,
    scale: FractionalScale120,
    client_w: i32,
    client_h: i32,
) -> PointLayout {
    let max_x = client_w.max(1).saturating_sub(1);
    let max_y = client_h.max(1).saturating_sub(1);
    PointLayout {
        x: logical_coord_to_physical(x, scale).clamp(0, max_x),
        y: logical_coord_to_physical(y, scale).clamp(0, max_y),
    }
}

fn pack_point_lparam(pt: PointLayout) -> i64 {
    i64::from(
        (u32::from_ne_bytes(pt.y.to_ne_bytes()) & 0xFFFF) << 16
            | (u32::from_ne_bytes(pt.x.to_ne_bytes()) & 0xFFFF),
    )
}

fn lookup_native_window_id(registry: &WindowRegistry, target_hwnd: u64) -> Option<u64> {
    registry.get(WindowHandle(target_hwnd)).map(|r| r.native_handle)
}

fn apply_wayland_event_to_state(state: &mut User32State, target_hwnd: u64, ev: WaylandInputEvent) {
    match ev {
        WaylandInputEvent::Key {
            key,
            pressed,
            time_ms,
            key_text,
        } => {
            if let Some(mapping) = evdev_to_key_mapping(key) {
                let prev_down = (state.kbd_bytes[usize::from(mapping.vk)] & 0x80) != 0;
                set_vk_pressed(state, mapping.vk, pressed);
                let l_param =
                    build_key_lparam(mapping.scan_code, mapping.extended, pressed, prev_down);
                let msg_vk = generic_modifier_vk(mapping.vk);
                let msg_code = if pressed { WM_KEYDOWN } else { WM_KEYUP };
                state.last_msg_time = time_ms;
                let mut ri_flags = 0u16;
                if !pressed {
                    ri_flags |= RI_KEY_BREAK;
                }
                if mapping.extended {
                    ri_flags |= RI_KEY_E0;
                }
                push_raw_packet(
                    state,
                    target_hwnd,
                    RawInputPacket::Keyboard(RawKeyboardPacket {
                        make_code: u16::from(mapping.scan_code),
                        flags: ri_flags,
                        vkey: u16::from(msg_vk),
                        message: msg_code,
                        extra_info: 0,
                        time_ms,
                    }),
                    time_ms,
                );
                if !state.hub.kbd_reg.suppress_legacy() {
                    let pt = state.cursor_pos;
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: msg_code,
                            padding0: 0,
                            w_param: u64::from(msg_vk),
                            l_param,
                            time: time_ms,
                            pt,
                            padding1: 0,
                        },
                    );
                    if pressed
                        && let Some(ch) = resolve_wm_char(mapping.vk, key, key_text, state.modifiers)
                    {
                        state.push_msg_for_hwnd(
                            target_hwnd,
                            MsgLayout {
                                hwnd: target_hwnd,
                                message: WM_CHAR,
                                padding0: 0,
                                w_param: u64::from(ch),
                                l_param,
                                time: time_ms,
                                pt,
                                padding1: 0,
                            },
                        );
                    }
                }
            }
        }
        WaylandInputEvent::PointerMotion { x, y, time_ms } => {
            state.hub.pointer_fsm.note_pointer_motion();
            let scale = lookup_native_window_id(&state.registry, target_hwnd)
                .and_then(|native_id| state.windows.iter().find(|(id, _)| *id == native_id))
                .map_or(FractionalScale120::UNITY, |(_, win)| win.scale_120());
            let (client_w, client_h) = state
                .registry
                .get(WindowHandle(target_hwnd))
                .map(|r| {
                    (
                        r.client_rect.right.saturating_sub(r.client_rect.left),
                        r.client_rect.bottom.saturating_sub(r.client_rect.top),
                    )
                })
                .filter(|(w, h)| *w > 0 && *h > 0)
                .unwrap_or_else(|| {
                    state
                        .wayland
                        .as_ref()
                        .map_or((1920, 1080), WaylandConnection::output_dimensions)
                });
            let mut pt = map_logical_pointer_to_client(x, y, scale, client_w, client_h);
            if let PointerConstraintMode::Confined(clip) = state.hub.pointer_fsm.mode() {
                let max_cx = clip.right.saturating_sub(1).max(clip.left);
                let max_cy = clip.bottom.saturating_sub(1).max(clip.top);
                pt.x = pt.x.clamp(clip.left, max_cx);
                pt.y = pt.y.clamp(clip.top, max_cy);
            }
            let prev_pt = state.cursor_pos;
            let had_pos = state.has_cursor_pos;
            state.has_cursor_pos = true;
            state.cursor_pos = pt;
            state.last_msg_time = time_ms;
            let is_locked = matches!(
                state.hub.pointer_fsm.mode(),
                PointerConstraintMode::Locked(_)
            );
            if had_pos && !is_locked {
                let dx = pt.x.saturating_sub(prev_pt.x);
                let dy = pt.y.saturating_sub(prev_pt.y);
                if dx != 0 || dy != 0 {
                    state.hub.record_dinput_mouse_delta(dx, dy);
                    push_raw_packet(
                        state,
                        target_hwnd,
                        RawInputPacket::Mouse(RawMousePacket {
                            dx,
                            dy,
                            button_flags: 0,
                            button_data: 0,
                            time_ms,
                        }),
                        time_ms,
                    );
                }
            }
            if !state.hub.mouse_reg.suppress_legacy() {
                let l_param = pack_point_lparam(pt);
                let w_param = current_mouse_wparam(state);
                state.push_msg_coalesced(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: WM_MOUSEMOVE,
                        padding0: 0,
                        w_param,
                        l_param,
                        time: time_ms,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::PointerButton {
            button,
            pressed,
            time_ms,
        } => {
            let effective_btn = if state.hub.swap_mouse_buttons {
                match button {
                    0x110 => 0x111,
                    0x111 => 0x110,
                    other => other,
                }
            } else {
                button
            };
            let (msg_id, extra_hiword, vk_u8, ri_flag) = match (effective_btn, pressed) {
                (0x110, true) => (WM_LBUTTONDOWN, 0u64, 0x01u8, RI_MOUSE_LEFT_BUTTON_DOWN),
                (0x110, false) => (WM_LBUTTONUP, 0u64, 0x01u8, RI_MOUSE_LEFT_BUTTON_UP),
                (0x111, true) => (WM_RBUTTONDOWN, 0u64, 0x02u8, RI_MOUSE_RIGHT_BUTTON_DOWN),
                (0x111, false) => (WM_RBUTTONUP, 0u64, 0x02u8, RI_MOUSE_RIGHT_BUTTON_UP),
                (0x112, true) => (WM_MBUTTONDOWN, 0u64, 0x04u8, RI_MOUSE_MIDDLE_BUTTON_DOWN),
                (0x112, false) => (WM_MBUTTONUP, 0u64, 0x04u8, RI_MOUSE_MIDDLE_BUTTON_UP),
                (0x113, true) => (WM_XBUTTONDOWN, 0x0001_0000u64, 0x05u8, RI_MOUSE_BUTTON_4_DOWN),
                (0x113, false) => (WM_XBUTTONUP, 0x0001_0000u64, 0x05u8, RI_MOUSE_BUTTON_4_UP),
                (0x114, true) => (WM_XBUTTONDOWN, 0x0002_0000u64, 0x06u8, RI_MOUSE_BUTTON_5_DOWN),
                (0x114, false) => (WM_XBUTTONUP, 0x0002_0000u64, 0x06u8, RI_MOUSE_BUTTON_5_UP),
                _ => return,
            };
            set_single_vk(state, vk_u8, pressed);
            let w_param = extra_hiword | current_mouse_wparam(state);
            state.last_msg_time = time_ms;
            let pt = state.cursor_pos;
            push_raw_packet(
                state,
                target_hwnd,
                RawInputPacket::Mouse(RawMousePacket {
                    dx: 0,
                    dy: 0,
                    button_flags: ri_flag,
                    button_data: 0,
                    time_ms,
                }),
                time_ms,
            );
            if !state.hub.mouse_reg.suppress_legacy() {
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: msg_id,
                        padding0: 0,
                        w_param,
                        l_param: pack_point_lparam(pt),
                        time: time_ms,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::PointerAxis {
            vertical_delta_120,
            horizontal_delta_120,
            time_ms,
        } => {
            state.last_msg_time = time_ms;
            let pt = state.cursor_pos;
            if vertical_delta_120 != 0 {
                state.hub.record_dinput_wheel(i32::from(vertical_delta_120));
                let wheel_u16 = u16::from_ne_bytes(vertical_delta_120.to_ne_bytes());
                let wp = (u64::from(wheel_u16) << 16) | current_mouse_wparam(state);
                push_raw_packet(
                    state,
                    target_hwnd,
                    RawInputPacket::Mouse(RawMousePacket {
                        dx: 0,
                        dy: 0,
                        button_flags: RI_MOUSE_WHEEL,
                        button_data: wheel_u16,
                        time_ms,
                    }),
                    time_ms,
                );
                if !state.hub.mouse_reg.suppress_legacy() {
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: WM_MOUSEWHEEL,
                            padding0: 0,
                            w_param: wp,
                            l_param: pack_point_lparam(pt),
                            time: time_ms,
                            pt,
                            padding1: 0,
                        },
                    );
                }
            }
            if horizontal_delta_120 != 0 {
                let hwheel_u16 = u16::from_ne_bytes(horizontal_delta_120.to_ne_bytes());
                let wp = (u64::from(hwheel_u16) << 16) | current_mouse_wparam(state);
                push_raw_packet(
                    state,
                    target_hwnd,
                    RawInputPacket::Mouse(RawMousePacket {
                        dx: 0,
                        dy: 0,
                        button_flags: RI_MOUSE_HWHEEL,
                        button_data: hwheel_u16,
                        time_ms,
                    }),
                    time_ms,
                );
                if !state.hub.mouse_reg.suppress_legacy() {
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: WM_MOUSEHWHEEL,
                            padding0: 0,
                            w_param: wp,
                            l_param: pack_point_lparam(pt),
                            time: time_ms,
                            pt,
                            padding1: 0,
                        },
                    );
                }
            }
        }
        WaylandInputEvent::RelativeMotion {
            dx_unaccel,
            dy_unaccel,
            time_ms,
        } => {
            state.hub.pointer_fsm.note_pointer_motion();
            let (dx, dy) = state.hub.rel_acc.accumulate(dx_unaccel, dy_unaccel);
            if dx == 0 && dy == 0 {
                return;
            }
            state.last_msg_time = time_ms;
            if matches!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Locked(_)) {
                state.hub.record_dinput_mouse_delta(dx, dy);
            }
            push_raw_packet(
                state,
                target_hwnd,
                RawInputPacket::Mouse(RawMousePacket {
                    dx,
                    dy,
                    button_flags: 0,
                    button_data: 0,
                    time_ms,
                }),
                time_ms,
            );
            if !state.hub.mouse_reg.is_registered() {
                let pt = PointLayout {
                    x: state.cursor_pos.x.saturating_add(dx),
                    y: state.cursor_pos.y.saturating_add(dy),
                };
                state.cursor_pos = pt;
                let l_param = pack_point_lparam(pt);
                let w_param = current_mouse_wparam(state);
                state.push_msg_coalesced(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: WM_MOUSEMOVE,
                        padding0: 0,
                        w_param,
                        l_param,
                        time: time_ms,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::Modifiers { mods } => {
            sync_modifiers_to_state(state, mods);
        }
        WaylandInputEvent::PointerLeave => {
            // Sesuai desain §6.1.1: `wl_pointer.leave` transien (mis. saat drag menyentuh tepi
            // atau transisi constraint) TIDAK boleh menghapus `capture_hwnd` maupun `clip_rect`.
            state.has_cursor_pos = false;
            state.hub.rel_acc.reset();
        }
        WaylandInputEvent::FocusGained => {
            let pt = state.cursor_pos;
            let time = state.last_msg_time;
            for (message, w_param) in [(WM_ACTIVATEAPP, 1u64), (WM_ACTIVATE, 1u64), (WM_SETFOCUS, 0u64)] {
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message,
                        padding0: 0,
                        w_param,
                        l_param: 0,
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::FocusLost => {
            let pt = state.cursor_pos;
            let time = state.last_msg_time;
            // Sintesis `WM_*BUTTONUP` untuk tombol mouse yang masih tertahan agar tidak macet.
            for (vk_idx, msg_id) in [
                (0x01usize, WM_LBUTTONUP),
                (0x02usize, WM_RBUTTONUP),
                (0x04usize, WM_MBUTTONUP),
                (0x05usize, WM_XBUTTONUP),
                (0x06usize, WM_XBUTTONUP),
            ] {
                if (state.kbd_bytes[vk_idx] & 0x80) != 0 {
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: msg_id,
                            padding0: 0,
                            w_param: 0,
                            l_param: pack_point_lparam(pt),
                            time,
                            pt,
                            padding1: 0,
                        },
                    );
                }
            }
            // Sintesis `WM_KEYUP` untuk semua tombol yang masih tertekan (terutama Alt/Ctrl/Shift/Win)
            // agar Unity dan `ZFGameBrowser` tidak pernah menyimpan modifier macet setelah Alt+Tab.
            for idx in 7usize..256usize {
                if (state.kbd_bytes[idx] & 0x80) == 0 {
                    continue;
                }
                if matches!(idx, 0xA0..=0xA5) {
                    continue;
                }
                let Ok(vk) = u8::try_from(idx) else {
                    continue;
                };
                let lookup_vk = match vk {
                    0x10 => 0xA0,
                    0x11 => 0xA2,
                    0x12 => 0xA4,
                    other => other,
                };
                let (scan, ext) = KEY_MAPPINGS
                    .iter()
                    .find(|e| e.vk == lookup_vk)
                    .map_or((0u8, false), |e| (e.scan_code, e.extended));
                let l_param = build_key_lparam(scan, ext, false, true);
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: WM_KEYUP,
                        padding0: 0,
                        w_param: u64::from(vk),
                        l_param,
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
            let caps_toggle = state.kbd_bytes[0x14] & 0x01;
            let num_toggle = state.kbd_bytes[0x90] & 0x01;
            let scroll_toggle = state.kbd_bytes[0x91] & 0x01;
            state.key_state = KeyStateTable::new();
            state.kbd_bytes = [0u8; 256];
            state.kbd_bytes[0x14] = caps_toggle;
            state.kbd_bytes[0x90] = num_toggle;
            state.kbd_bytes[0x91] = scroll_toggle;
            state.modifiers = ModifierFlags {
                caps_lock: caps_toggle != 0,
                num_lock: num_toggle != 0,
                ..ModifierFlags::default()
            };
            state.capture_hwnd = 0;
            for message in [WM_KILLFOCUS, WM_ACTIVATE, WM_ACTIVATEAPP] {
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message,
                        padding0: 0,
                        w_param: 0,
                        l_param: 0,
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
            unlock_pointer_state(state);
        }
    }
}

const WM_DEVICECHANGE: u32 = 0x0219;
const WM_INPUT_DEVICE_CHANGE: u32 = 0x00FE;
const DBT_DEVNODES_CHANGED: u64 = 0x0007;
const DBT_DEVICEARRIVAL: u64 = 0x8000;
const DBT_DEVICEREMOVECOMPLETE: u64 = 0x8004;
const DBT_DEVTYP_DEVICEINTERFACE: u32 = 0x0000_0005;
const DEVICE_NOTIFY_ALL_INTERFACE_CLASSES: u32 = 0x0000_0004;
const GIDC_ARRIVAL: u64 = 1;
const GIDC_REMOVAL: u64 = 2;

/// DevBroadcastDeviceInterfaceWLayout - Representasi ABI `DEV_BROADCAST_DEVICEINTERFACE_W` (284 byte).
#[repr(C)]
#[derive(Clone, Copy)]
struct DevBroadcastDeviceInterfaceWLayout {
    dbcc_size: u32,
    dbcc_devicetype: u32,
    dbcc_reserved: u32,
    dbcc_classguid: [u8; 16],
    dbcc_name: [u16; 128],
}

const _: () = assert!(core::mem::size_of::<DevBroadcastDeviceInterfaceWLayout>() == 284);
const _: () = assert!(core::mem::offset_of!(DevBroadcastDeviceInterfaceWLayout, dbcc_classguid) == 12);
const _: () = assert!(core::mem::offset_of!(DevBroadcastDeviceInterfaceWLayout, dbcc_name) == 28);

static DEV_BROADCAST_SLOTS: OnceLock<
    [DevBroadcastDeviceInterfaceWLayout; windows_runtime::input::hid_gamepad::MAX_GAMEPAD_SLOTS],
> = OnceLock::new();

fn static_dev_broadcast_ptr(slot: usize) -> i64 {
    let table = DEV_BROADCAST_SLOTS.get_or_init(|| {
        core::array::from_fn(|idx| {
            let mut path_buf = [0u8; 128];
            let n = windows_runtime::input::hid_gamepad::format_hid_device_path(idx, &mut path_buf);
            let s = core::str::from_utf8(&path_buf[..n]).unwrap_or("");
            let mut dbcc_name = [0u16; 128];
            for (i, unit) in s.encode_utf16().take(127).enumerate() {
                dbcc_name[i] = unit;
            }
            DevBroadcastDeviceInterfaceWLayout {
                dbcc_size: 284,
                dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE,
                dbcc_reserved: 0,
                dbcc_classguid: windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID,
                dbcc_name,
            }
        })
    });
    let idx = slot.min(windows_runtime::input::hid_gamepad::MAX_GAMEPAD_SLOTS - 1);
    let addr = core::ptr::from_ref(&table[idx]).addr();
    i64::try_from(addr).unwrap_or(0)
}

fn dispatch_gamepad_hotplug_messages(
    state: &mut User32State,
    target_hwnd: u64,
    hotplug: &[(usize, bool)],
) {
    let time = state.last_msg_time;
    let pt = state.last_msg_pos;
    let hid_guid = windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID;
    for &(slot, connected) in hotplug {
        let w_arrival = if connected {
            DBT_DEVICEARRIVAL
        } else {
            DBT_DEVICEREMOVECOMPLETE
        };
        let l_param = static_dev_broadcast_ptr(slot);
        let mut notified_any = false;
        let targets: Vec<u64> = state
            .dev_notifications
            .iter()
            .filter(|&&(_, hwnd, guid, all)| hwnd != 0 && (all || guid == hid_guid))
            .map(|&(_, hwnd, _, _)| hwnd)
            .collect();
        for hwnd in targets {
            notified_any = true;
            state.push_msg_for_hwnd(
                hwnd,
                MsgLayout {
                    hwnd,
                    message: WM_DEVICECHANGE,
                    padding0: 0,
                    w_param: w_arrival,
                    l_param,
                    time,
                    pt,
                    padding1: 0,
                },
            );
            state.push_msg_for_hwnd(
                hwnd,
                MsgLayout {
                    hwnd,
                    message: WM_DEVICECHANGE,
                    padding0: 0,
                    w_param: DBT_DEVNODES_CHANGED,
                    l_param: 0,
                    time,
                    pt,
                    padding1: 0,
                },
            );
        }
        if !notified_any && target_hwnd != 0 {
            state.push_msg_for_hwnd(
                target_hwnd,
                MsgLayout {
                    hwnd: target_hwnd,
                    message: WM_DEVICECHANGE,
                    padding0: 0,
                    w_param: DBT_DEVNODES_CHANGED,
                    l_param: 0,
                    time,
                    pt,
                    padding1: 0,
                },
            );
        }
        if state.hub.hid_reg.wants_devnotify() {
            let ri_hwnd = if state.hub.hid_target_hwnd != 0 {
                state.hub.hid_target_hwnd
            } else {
                target_hwnd
            };
            if ri_hwnd != 0 {
                let h_device = crate::backend::input::hub::RAW_DEVICE_HID_HANDLE_BASE
                    .saturating_add(u64::try_from(slot).unwrap_or(0));
                state.push_msg_for_hwnd(
                    ri_hwnd,
                    MsgLayout {
                        hwnd: ri_hwnd,
                        message: WM_INPUT_DEVICE_CHANGE,
                        padding0: 0,
                        w_param: if connected { GIDC_ARRIVAL } else { GIDC_REMOVAL },
                        l_param: i64::try_from(h_device).unwrap_or(0),
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
    }
}

fn pump_wayland_into_state(state: &mut User32State) {
    let events = match state.wayland.as_mut() {
        Some(conn) => conn.pump_events(0),
        None => return,
    };
    let target_hwnd = pick_primary_hwnd(state);
    for ev in events {
        if matches!(ev, WaylandInputEvent::FocusLost) {
            GLOBAL_KEY_BITMAP.clear_non_locks();
        }
        apply_wayland_event_to_state(state, target_hwnd, ev);
    }
    let wants_hid_packets = state.hub.hid_reg.is_registered();
    let (hotplug, hid_reports) = if let Ok(mut ev_hub) = crate::backend::input::evdev::global_evdev_hub().lock()
    {
        let hp = ev_hub.drain_hotplug_events();
        let reports = if wants_hid_packets {
            ev_hub.drain_hid_events()
        } else {
            Vec::new()
        };
        (hp, reports)
    } else {
        (Vec::new(), Vec::new())
    };
    if !hotplug.is_empty() {
        dispatch_gamepad_hotplug_messages(state, target_hwnd, &hotplug);
    }
    if !hid_reports.is_empty() {
        let time_ms = state.last_msg_time;
        for (slot, report) in hid_reports {
            let h_device = crate::backend::input::hub::RAW_DEVICE_HID_HANDLE_BASE
                .saturating_add(u64::try_from(slot).unwrap_or(0));
            push_raw_packet(
                state,
                target_hwnd,
                RawInputPacket::Hid(crate::backend::input::hub::RawHidPacket { h_device, report }),
                time_ms,
            );
        }
    }
    sync_global_key_bitmap(state);
}

fn call_wndproc_unlocked(wnd_proc: u64, hwnd: u64, msg: u32, w_param: u64, l_param: i64) -> i64 {
    if wnd_proc == 0 {
        return user32_def_window_proc_w(hwnd, msg, w_param, l_param);
    }
    let Ok(addr) = usize::try_from(wnd_proc) else {
        return 0;
    };
    let ptr = core::ptr::with_exposed_provenance::<()>(addr);
    // SAFETY: `wnd_proc` terdaftar via `RegisterClass*` / `SetWindowLongPtr*` dan mutex sudah dilepas.
    let func: extern "win64" fn(u64, u32, u64, i64) -> i64 = unsafe { core::mem::transmute(ptr) };
    func(hwnd, msg, w_param, l_param)
}

fn peek_message_inner(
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

extern "win64" fn user32_peek_message_a(
    msg_out: *mut MsgLayout,
    hwnd: u64,
    min: u32,
    max: u32,
    flags: u32,
) -> i32 {
    peek_message_inner(msg_out, hwnd, min, max, flags)
}
extern "win64" fn user32_get_message_w(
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
extern "win64" fn user32_translate_message(_msg: *const MsgLayout) -> i32 {
    1
}
extern "win64" fn user32_dispatch_message_w(msg_ptr: *const MsgLayout) -> i64 {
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
extern "win64" fn user32_send_message_w(hwnd: u64, msg: u32, w_param: u64, l_param: i64) -> i64 {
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
extern "win64" fn user32_send_message_timeout_w(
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
extern "win64" fn user32_call_window_proc_w(
    prev: u64,
    hwnd: u64,
    msg: u32,
    wp: u64,
    lp: i64,
) -> i64 {
    call_wndproc_unlocked(prev, hwnd, msg, wp, lp)
}
extern "win64" fn user32_post_quit_message(exit_code: i32) {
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
extern "win64" fn user32_get_async_key_state(vk: i32) -> i16 {
    let Ok(idx) = u8::try_from(vk) else {
        return 0;
    };
    GLOBAL_KEY_BITMAP.get_async_key_state(idx)
}
extern "win64" fn user32_get_key_state(vk: i32) -> i16 {
    let Ok(idx) = u8::try_from(vk) else {
        return 0;
    };
    GLOBAL_KEY_BITMAP.get_key_state(idx)
}
extern "win64" fn user32_get_window_long_ptr_w(hwnd: u64, index: i32) -> u64 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .registry
        .get_window_long(WindowHandle(hwnd), index)
        .unwrap_or(0)
}
extern "win64" fn user32_set_window_long_ptr_w(hwnd: u64, index: i32, value: u64) -> u64 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .registry
        .set_window_long(WindowHandle(hwnd), index, value)
        .unwrap_or(0)
}
extern "win64" fn user32_get_window_long_a(hwnd: u64, index: i32) -> u32 {
    u32::try_from(user32_get_window_long_ptr_w(hwnd, index) & 0xFFFF_FFFF).unwrap_or(0)
}
extern "win64" fn user32_set_window_long_a(hwnd: u64, index: i32, value: u32) -> u32 {
    u32::try_from(user32_set_window_long_ptr_w(hwnd, index, u64::from(value)) & 0xFFFF_FFFF)
        .unwrap_or(0)
}
extern "win64" fn user32_get_system_metrics(index: i32) -> i32 {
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
extern "win64" fn user32_get_cursor_pos(pt_out: *mut PointLayout) -> i32 {
    if pt_out.is_null() {
        return 0;
    }
    let pt = state_lock().lock().unwrap_or_else(|e| e.into_inner()).cursor_pos;
    // SAFETY: `pt_out` writable 8 byte.
    unsafe { pt_out.write(pt) };
    1
}
extern "win64" fn user32_set_cursor_pos(x: i32, y: i32) -> i32 {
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
extern "win64" fn user32_client_to_screen(_hwnd: u64, _pt: *mut PointLayout) -> i32 {
    1
}
extern "win64" fn user32_screen_to_client(_hwnd: u64, _pt: *mut PointLayout) -> i32 {
    1
}
extern "win64" fn user32_copy_rect(dst: *mut RectLayout, src: *const RectLayout) -> i32 {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    // SAFETY: `src` readable dan `dst` writable 16 byte.
    unsafe { dst.write(*src) };
    1
}
extern "win64" fn user32_pt_in_rect(rect: *const RectLayout, pt: PointLayout) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: `rect` readable 16 byte.
    let r = unsafe { *rect };
    i32::from(pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom)
}
extern "win64" fn user32_show_window(hwnd: u64, cmd: i32) -> i32 {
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
extern "win64" fn user32_update_window(_hwnd: u64) -> i32 {
    1
}
extern "win64" fn user32_validate_rect(_hwnd: u64, _rect: *const RectLayout) -> i32 {
    1
}
extern "win64" fn user32_is_window_visible(hwnd: u64) -> i32 {
    user32_is_window(hwnd)
}
extern "win64" fn user32_is_iconic(_hwnd: u64) -> i32 {
    0
}
extern "win64" fn user32_get_active_window() -> u64 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if g.active_hwnd != 0 {
        g.active_hwnd
    } else {
        g.registry.foreground_window().map(|h| h.0).unwrap_or(0)
    }
}
extern "win64" fn user32_set_active_window(hwnd: u64) -> u64 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = if g.active_hwnd != 0 {
        g.active_hwnd
    } else {
        g.registry.foreground_window().map(|h| h.0).unwrap_or(0)
    };
    g.active_hwnd = hwnd;
    prev
}
extern "win64" fn user32_get_focus() -> u64 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    pick_primary_hwnd(&g)
}
extern "win64" fn user32_set_focus(hwnd: u64) -> u64 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = g.focus_hwnd;
    g.focus_hwnd = hwnd;
    prev
}
extern "win64" fn user32_set_foreground_window(hwnd: u64) -> i32 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    g.active_hwnd = hwnd;
    1
}
extern "win64" fn user32_set_capture(hwnd: u64) -> u64 {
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
extern "win64" fn user32_release_capture() -> i32 {
    state_lock().lock().unwrap_or_else(|e| e.into_inner()).capture_hwnd = 0;
    1
}
extern "win64" fn user32_get_desktop_window() -> u64 {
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
extern "win64" fn user32_release_dc(_hwnd: u64, hdc: u64) -> i32 {
    if hdc == 0 {
        return 0;
    }
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = g.dc_windows.iter().rposition(|&(h, _)| h == hdc) {
        let _ = g.dc_windows.swap_remove(pos);
    }
    1
}
extern "win64" fn user32_get_parent(_hwnd: u64) -> u64 {
    0
}
extern "win64" fn user32_get_window_thread_process_id(hwnd: u64, pid_out: *mut u32) -> u32 {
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
extern "win64" fn user32_monitor_from_window(_hwnd: u64, _flags: u32) -> u64 {
    PRIMARY_MONITOR_HANDLE
}
extern "win64" fn user32_monitor_from_rect(_rect: *const RectLayout, _flags: u32) -> u64 {
    PRIMARY_MONITOR_HANDLE
}
extern "win64" fn user32_get_monitor_info_a(monitor: u64, info: *mut MonitorInfoLayout) -> i32 {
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
struct WndClassWLayout {
    style: u32,
    padding0: u32,
    wnd_proc: u64,
    cls_extra: i32,
    wnd_extra: i32,
    instance: u64,
    icon: u64,
    cursor: u64,
    background: u64,
    menu_name: *const u16,
    class_name: *const u16,
}

const _: () = assert!(core::mem::size_of::<WndClassWLayout>() == 72);
const _: () = assert!(core::mem::offset_of!(WndClassWLayout, class_name) == 64);

extern "win64" fn user32_register_class_w(wc: *const WndClassWLayout) -> u16 {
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
extern "win64" fn user32_unregister_class_w(_name: *const u16, _inst: u64) -> i32 {
    1
}
extern "win64" fn user32_get_message_time() -> i32 {
    i32::from_ne_bytes(
        state_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_msg_time
            .to_ne_bytes(),
    )
}
extern "win64" fn user32_get_message_pos() -> u32 {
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
extern "win64" fn user32_get_message_extra_info() -> i64 {
    0
}
extern "win64" fn user32_msg_wait(
    count: u32,
    handles: *const u64,
    _wait_all: i32,
    ms: u32,
    mask: u32,
) -> u32 {
    user32_msg_wait_for_multiple_objects_ex(count, handles, ms, mask, 0)
}
extern "win64" fn user32_ret_one() -> i32 {
    1
}
extern "win64" fn user32_ret_zero() -> u64 {
    0
}
extern "win64" fn user32_get_double_click_time() -> u32 {
    500
}
extern "win64" fn user32_get_caret_blink_time() -> u32 {
    530
}
extern "win64" fn user32_register_window_message_a(_s: *const u8) -> u32 {
    0xC001
}
extern "win64" fn user32_clip_cursor(rect: *const RectLayout) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if rect.is_null() {
        guard.hub.pointer_fsm.set_clip_cursor(None);
    } else {
        // SAFETY: Kontrak `ClipCursor` menjamin `rect` readable 16 byte bila non-null.
        let r = unsafe { rect.read_unaligned() };
        guard.hub.pointer_fsm.set_clip_cursor(Some(r));
    }
    let hwnd = pick_primary_hwnd(&guard);
    sync_pointer_constraint_to_wayland(&mut guard, hwnd);
    // Tetap kembali TRUE agar game tidak crash bila compositor tidak menyediakan global v1.
    1
}

extern "win64" fn user32_get_clip_cursor(rect_out: *mut RectLayout) -> i32 {
    if rect_out.is_null() {
        return 0;
    }
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let rect = guard.hub.pointer_fsm.active_clip_rect().unwrap_or_else(|| {
        let (w, h) = guard
            .wayland
            .as_ref()
            .map_or((1920, 1080), WaylandConnection::output_dimensions);
        RectLayout {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        }
    });
    // SAFETY: Kontrak `GetClipCursor` menjamin `rect_out` writable 16 byte.
    unsafe { rect_out.write_unaligned(rect) };
    1
}

#[derive(Clone, Copy, Debug)]
struct DragPollState {
    button_down: bool,
    cursor_pos: PointLayout,
    cancelled: bool,
}

fn drag_detect_loop(pt: PointLayout, mut poll: impl FnMut() -> DragPollState) -> i32 {
    loop {
        let st = poll();
        if !st.button_down || st.cancelled {
            return 0;
        }
        let dx = st.cursor_pos.x.saturating_sub(pt.x).unsigned_abs();
        let dy = st.cursor_pos.y.saturating_sub(pt.y).unsigned_abs();
        if dx >= 4 || dy >= 4 {
            return 1;
        }
    }
}

extern "win64" fn user32_drag_detect(_hwnd: u64, pt: PointLayout) -> i32 {
    let (initial_down, start_focus) = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let down = GLOBAL_KEY_BITMAP.is_down(0x01) || (guard.kbd_bytes[0x01] & 0x80) != 0;
        (down, guard.focus_hwnd)
    };
    if !initial_down {
        return 0;
    }
    let mut first = true;
    drag_detect_loop(pt, || {
        if !first {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        first = false;
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        pump_wayland_into_state(&mut guard);
        let focus_changed = start_focus != 0 && guard.focus_hwnd != start_focus;
        let disconnected = guard
            .wayland
            .as_ref()
            .is_some_and(WaylandConnection::is_disconnected);
        DragPollState {
            button_down: (guard.kbd_bytes[0x01] & 0x80) != 0,
            cursor_pos: guard.cursor_pos,
            cancelled: focus_changed || disconnected,
        }
    })
}

extern "win64" fn user32_swap_mouse_button(swap: i32) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = i32::from(guard.hub.swap_mouse_buttons);
    guard.hub.swap_mouse_buttons = swap != 0;
    prev
}

extern "win64" fn user32_register_raw_input_devices(
    devices: *const RawInputDeviceLayout,
    num_devices: u32,
    cb_size: u32,
) -> i32 {
    if devices.is_null() || num_devices == 0 || cb_size < 16 {
        return 0;
    }
    let count = usize::try_from(num_devices).unwrap_or(0).min(64);
    let mut copied = SmallVec::<[RawInputDeviceLayout; 8]>::new();
    for i in 0..count {
        // SAFETY: Pemanggil Win64 menjamin `devices` berisi `num_devices` entri valid.
        copied.push(unsafe { devices.add(i).read_unaligned() });
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.hub.register_raw_devices(&copied)
}

extern "win64" fn user32_show_cursor(show: i32) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev_mode = guard.hub.pointer_fsm.mode();
    let count = guard.hub.pointer_fsm.show_cursor(show != 0);
    if guard.hub.pointer_fsm.mode() != prev_mode {
        let hwnd = pick_primary_hwnd(&guard);
        sync_pointer_constraint_to_wayland(&mut guard, hwnd);
    } else {
        sync_wayland_cursor_visibility(&mut guard);
    }
    count
}

extern "win64" fn user32_set_cursor(hcursor: u64) -> u64 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev_mode = guard.hub.pointer_fsm.mode();
    let prev = guard.hub.pointer_fsm.set_cursor(hcursor);
    if guard.hub.pointer_fsm.mode() != prev_mode {
        let hwnd = pick_primary_hwnd(&guard);
        sync_pointer_constraint_to_wayland(&mut guard, hwnd);
    } else {
        sync_wayland_cursor_visibility(&mut guard);
    }
    prev
}

extern "win64" fn user32_get_cursor() -> u64 {
    state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .hub
        .pointer_fsm
        .current_cursor()
}

extern "win64" fn user32_create_icon_indirect(icon_info: *const u8) -> u64 {
    use windows_runtime::input::cursor_bitmap::{IconInfoLayout, RawBitmapView, convert_icon_to_argb8888};

    if icon_info.is_null() {
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin `ICONINFO` 32 byte readable bila non-null.
    let info = unsafe { icon_info.cast::<IconInfoLayout>().read_unaligned() };
    if info.hbm_color == 0 && info.hbm_mask == 0 {
        return 0;
    }
    // Snapshot bitmap di luar `USER32_STATE` lock (mematuhi urutan lock §5.1).
    let color_snap = if info.hbm_color != 0 {
        crate::win32::gdi32::bitmap_dib::snapshot_bitmap(info.hbm_color)
    } else {
        None
    };
    let mask_snap = if info.hbm_mask != 0 {
        crate::win32::gdi32::bitmap_dib::snapshot_bitmap(info.hbm_mask)
    } else {
        None
    };
    if info.hbm_color != 0 && color_snap.is_none() {
        return 0;
    }
    if info.hbm_mask != 0 && mask_snap.is_none() {
        return 0;
    }
    let color_view = color_snap.as_ref().map(|s| RawBitmapView {
        width: s.width,
        height: s.height,
        bit_count: s.bit_count,
        stride_bytes: s.stride_bytes,
        pixels: &s.pixels,
    });
    let mask_view = mask_snap.as_ref().map(|s| RawBitmapView {
        width: s.width,
        height: s.height,
        bit_count: s.bit_count,
        stride_bytes: s.stride_bytes,
        pixels: &s.pixels,
    });
    let Some(converted) = convert_icon_to_argb8888(info.x_hotspot, info.y_hotspot, color_view, mask_view)
    else {
        return 0;
    };
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let handle = guard.next_cursor_handle;
    guard.next_cursor_handle = guard.next_cursor_handle.saturating_add(1);
    guard
        .custom_cursors
        .insert(handle, CursorRecord::Custom(converted));
    handle
}

/// user32_get_icon_info - Implementasi ABI `user32!GetIconInfo` atas `CursorStore` snapshot.
///
/// # Parameters
/// - `hicon`: Handle kursor/ikon.
/// - `piconinfo`: Buffer tujuan `ICONINFO` 32 byte.
///
/// # Returns
/// `1` jika handle dikenal dan `ICONINFO` terisi, `0` jika null atau tak dikenal.
///
/// # Context
/// Dipanggil dari `user32_wave5b::resolve_user32_wave5b_symbol`.
pub(crate) extern "win64" fn user32_get_icon_info(hicon: u64, piconinfo: *mut u8) -> i32 {
    use windows_runtime::input::cursor_bitmap::IconInfoLayout;

    if hicon == 0 || piconinfo.is_null() {
        return 0;
    }
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let info = if let Some(rec) = guard.custom_cursors.get(&hicon) {
        match rec {
            CursorRecord::Custom(cur) => IconInfoLayout {
                f_icon: 0,
                x_hotspot: cur.hotspot_x,
                y_hotspot: cur.hotspot_y,
                pad0: 0,
                hbm_mask: 0,
                hbm_color: 0,
            },
            CursorRecord::System(_) => IconInfoLayout {
                f_icon: 0,
                x_hotspot: 0,
                y_hotspot: 0,
                pad0: 0,
                hbm_mask: 0,
                hbm_color: 0,
            },
        }
    } else if system_shape_for_handle(hicon).is_some() {
        IconInfoLayout {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            pad0: 0,
            hbm_mask: 0,
            hbm_color: 0,
        }
    } else {
        return 0;
    };
    drop(guard);
    // SAFETY: Pemanggil Win64 menjamin `piconinfo` writable minimal 32 byte.
    unsafe { piconinfo.cast::<IconInfoLayout>().write_unaligned(info) };
    1
}

extern "win64" fn user32_destroy_icon(hicon: u64) -> i32 {
    if hicon == 0 {
        return 0;
    }
    if system_shape_for_handle(hicon).is_some() {
        return 1;
    }
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let removed = guard.custom_cursors.remove(&hicon).is_some();
    if removed && guard.hub.pointer_fsm.current_cursor() == hicon {
        let _ = guard.hub.pointer_fsm.set_cursor(DEFAULT_CURSOR_HANDLE);
        sync_wayland_cursor_visibility(&mut guard);
    }
    i32::from(removed)
}
fn collect_raw_hid_devices() -> Vec<(u64, u16, u16)> {
    let Ok(mut ev) = crate::backend::input::evdev::global_evdev_hub().lock() else {
        return Vec::new();
    };
    ev.active_slots()
        .into_iter()
        .map(|(slot, st)| {
            (
                crate::backend::input::hub::RAW_DEVICE_HID_HANDLE_BASE.saturating_add(u64::try_from(slot).unwrap_or(0)),
                st.hid_vendor_id,
                st.hid_product_id,
            )
        })
        .collect()
}

/// snapshot_dinput_mouse_keyboard - Mengambil snapshot delta mouse & tabel `DIK_*` untuk `dinput8.dll`.
pub(crate) fn snapshot_dinput_mouse_keyboard() -> crate::backend::input::hub::DirectInputSnapshot {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    pump_wayland_into_state(&mut guard);
    let kbd = guard.kbd_bytes;
    guard.hub.take_dinput_snapshot(&kbd)
}

/// set_directinput_mouse_exclusive - Meneruskan mode `DISCL_EXCLUSIVE` mouse DirectInput ke `PointerModeMachine`.
pub(crate) fn set_directinput_mouse_exclusive(active: bool) {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev_mode = guard.hub.pointer_fsm.mode();
    guard.hub.pointer_fsm.set_directinput_exclusive(active);
    if guard.hub.pointer_fsm.mode() != prev_mode {
        let hwnd = pick_primary_hwnd(&guard);
        sync_pointer_constraint_to_wayland(&mut guard, hwnd);
    }
}

extern "win64" fn user32_get_raw_input_device_list(
    list: *mut u8,
    count: *mut u32,
    cb_size: u32,
) -> u32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let hid_devs = collect_raw_hid_devices();
    guard
        .hub
        .enumerate_raw_devices(list.cast::<RawDeviceListEntryLayout>(), count, cb_size, &hid_devs)
}
extern "win64" fn user32_get_raw_input_buffer(data: *mut u8, size: *mut u32, hdr: u32) -> u32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    pump_wayland_into_state(&mut guard);
    guard.hub.drain_raw_input_buffer(data, size, hdr)
}
extern "win64" fn user32_get_raw_input_data(
    hraw: u64,
    command: u32,
    data: *mut u8,
    size: *mut u32,
    _hdr: u32,
) -> u32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.hub.read_raw_input_data(hraw, command, data, size)
}
extern "win64" fn user32_get_raw_input_device_info_w(
    h_device: u64,
    command: u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let hid_devs = collect_raw_hid_devices();
    guard
        .hub
        .get_raw_device_info_w(h_device, command, data, size, &hid_devs)
}
extern "win64" fn user32_get_last_input_info(info: *mut u8) -> i32 {
    if info.is_null() {
        return 0;
    }
    let t = state_lock().lock().unwrap_or_else(|e| e.into_inner()).last_msg_time;
    // SAFETY: `LASTINPUTINFO` berukuran 8 byte (`cbSize`, `dwTime`).
    unsafe {
        info.cast::<u32>().write_unaligned(8);
        info.add(4).cast::<u32>().write_unaligned(t);
    }
    1
}
extern "win64" fn user32_get_kbd_layout_name_w(buf: *mut u16) -> i32 {
    if buf.is_null() {
        return 0;
    }
    let us: [u16; 9] = [b'0' as u16, b'0' as u16, b'0' as u16, b'0' as u16, b'0' as u16, b'4' as u16, b'0' as u16, b'9' as u16, 0];
    // SAFETY: `buf` memiliki kapasitas `KL_NAMELENGTH` (9 unit `u16`).
    unsafe { core::ptr::copy_nonoverlapping(us.as_ptr(), buf, 9) };
    1
}
extern "win64" fn user32_wsprintf_w(buf: *mut u16, fmt: *const u16) -> i32 {
    if buf.is_null() || fmt.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while i < 511 {
        // SAFETY: `fmt` null-terminated UTF-16LE dan `buf` writable.
        let ch = unsafe { fmt.add(i).read() };
        // SAFETY: `buf` writable minimal sampai panjang format.
        unsafe { buf.add(i).write(ch) };
        if ch == 0 {
            return i32::try_from(i).unwrap_or(0);
        }
        i += 1;
    }
    // SAFETY: Pastikan terminator null selalu tertulis pada unit ke-512 (`index 511`).
    unsafe { buf.add(511).write(0) };
    511
}

define_traced_stub!(u32_stub_call_next_hook, "user32.dll", "CallNextHookEx", StubReturnKind::Zero);
define_traced_stub!(u32_stub_dialog_box, "user32.dll", "DialogBoxParamW", StubReturnKind::Zero);
define_traced_stub!(u32_stub_end_dialog, "user32.dll", "EndDialog", StubReturnKind::One);
define_traced_stub!(u32_stub_get_key_name, "user32.dll", "GetKeyNameTextW", StubReturnKind::Zero);
define_traced_stub!(u32_stub_get_user_obj_a, "user32.dll", "GetUserObjectInformationA", StubReturnKind::Zero);
define_traced_stub!(u32_stub_get_user_obj_w, "user32.dll", "GetUserObjectInformationW", StubReturnKind::Zero);

const CF_TEXT: u32 = 1;
const CF_UNICODETEXT: u32 = 13;

struct SharedClipboardCache {
    text_utf8: String,
    seq: u32,
    last_hash: u64,
    unicode_heap_ptr: usize,
    ansi_heap_ptr: usize,
    unicode_fallback: Vec<u16>,
    ansi_fallback: Vec<u8>,
}

impl SharedClipboardCache {
    const fn new() -> Self {
        Self {
            text_utf8: String::new(),
            seq: 0,
            last_hash: 0,
            unicode_heap_ptr: 0,
            ansi_heap_ptr: 0,
            unicode_fallback: Vec::new(),
            ansi_fallback: Vec::new(),
        }
    }
}

static CLIPBOARD_STATE: Mutex<SharedClipboardCache> = Mutex::new(SharedClipboardCache::new());

fn clipboard_file_path() -> Option<std::path::PathBuf> {
    let root = linux_host::ipc::namespace::active_ipc_root();
    if root.is_empty() {
        return None;
    }
    let s = core::str::from_utf8(&root).ok()?;
    if s.is_empty() {
        return None;
    }
    Some(std::path::PathBuf::from(s).join("clipboard.utf8"))
}

fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn refresh_clipboard_from_ipc(cache: &mut SharedClipboardCache) {
    let Some(path) = clipboard_file_path() else {
        return;
    };
    let disk_text = match std::fs::read(&path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    };
    let h = if disk_text.is_empty() {
        0
    } else {
        fnv1a_hash(disk_text.as_bytes()).max(1)
    };
    if h != cache.last_hash || disk_text != cache.text_utf8 {
        cache.text_utf8 = disk_text;
        cache.last_hash = h;
        cache.seq = cache.seq.wrapping_add(1).max(1);
    }
}

/// store_shared_clipboard_utf8 - Menyimpan teks clipboard UTF-8 dari Wayland ke cache dan namespace IPC.
///
/// # Parameters
/// - `text`: Teks UTF-8 yang diterima dari `wl_data_offer` atau `SetClipboardData`.
///
/// # Context
/// Menulis `<ipc_root>/clipboard.utf8` agar proses anak seperti `ZFGameBrowser.exe` ikut menerima clipboard terbaru.
pub(crate) fn store_shared_clipboard_utf8(text: &str) {
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let h = if text.is_empty() {
        0
    } else {
        fnv1a_hash(text.as_bytes()).max(1)
    };
    if h != cache.last_hash || text != cache.text_utf8 {
        cache.text_utf8.clear();
        cache.text_utf8.push_str(text);
        cache.last_hash = h;
        cache.seq = cache.seq.wrapping_add(1).max(1);
    }
    if let Some(path) = clipboard_file_path() {
        if text.is_empty() {
            let _ = std::fs::remove_file(&path);
        } else {
            let tmp = path.with_extension("utf8.tmp");
            if std::fs::write(&tmp, text.as_bytes()).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            } else {
                let _ = std::fs::write(&path, text.as_bytes());
            }
        }
    }
}

fn free_cached_heap_ptr(slot: &mut usize) {
    let addr = *slot;
    *slot = 0;
    if addr != 0 {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(addr);
        // SAFETY: `ptr` berasal dari `win64_heap_alloc(PROCESS_HEAP_HANDLE, ...)` milik cache clipboard ini.
        let _ = unsafe {
            linux_host::win32::kernel32::win64_heap_free(
                windows_runtime::Handle::PROCESS_HEAP_HANDLE.0,
                0,
                ptr,
            )
        };
    }
}

extern "win64" fn user32_open_clipboard(_hwnd: u64) -> i32 {
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    refresh_clipboard_from_ipc(&mut cache);
    1
}

extern "win64" fn user32_close_clipboard() -> i32 {
    1
}

extern "win64" fn user32_empty_clipboard() -> i32 {
    store_shared_clipboard_utf8("");
    let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
    free_cached_heap_ptr(&mut cache.unicode_heap_ptr);
    free_cached_heap_ptr(&mut cache.ansi_heap_ptr);
    cache.unicode_fallback.clear();
    cache.ansi_fallback.clear();
    1
}

extern "win64" fn user32_is_clipboard_format_available(format: u32) -> i32 {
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

extern "win64" fn user32_get_clipboard_data(format: u32) -> u64 {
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

extern "win64" fn user32_set_clipboard_data(format: u32, h_mem: u64) -> u64 {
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
fn format_message_box_line(title: &str, text: &str) -> String {
    format!("[MSGBOX] \"{title}\": \"{text}\"")
}

fn read_ansi_lossy(ptr: *const u8, max_len: usize) -> String {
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

extern "win64" fn u32_message_box_a(
    _hwnd: u64,
    text: *const u8,
    caption: *const u8,
    _box_type: u32,
) -> i32 {
    let title = read_ansi_lossy(caption, 256);
    let body = read_ansi_lossy(text, 1024);
    eprintln!("{}", format_message_box_line(&title, &body));
    1 // IDOK
}

extern "win64" fn u32_message_box_w(
    _hwnd: u64,
    text: *const u16,
    caption: *const u16,
    _box_type: u32,
) -> i32 {
    let title_w = read_wide_cstr(caption, 256);
    let body_w = read_wide_cstr(text, 1024);
    let title = String::from_utf16_lossy(&title_w);
    let body = String::from_utf16_lossy(&body_w);
    eprintln!("{}", format_message_box_line(&title, &body));
    1 // IDOK
}

extern "win64" fn user32_register_device_notification_w(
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

extern "win64" fn user32_unregister_device_notification(handle: u64) -> i32 {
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
define_traced_stub!(u32_stub_set_win_hook, "user32.dll", "SetWindowsHookExW", StubReturnKind::Zero);
define_traced_stub!(u32_stub_unhook_win_hook, "user32.dll", "UnhookWindowsHookEx", StubReturnKind::One);
define_traced_stub!(u32_stub_unreg_pwr_notif, "user32.dll", "UnregisterPowerSettingNotification", StubReturnKind::One);

extern "win64" fn user32_create_window_ex_a(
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

extern "win64" fn user32_get_class_info_w(
    _instance: u64,
    _class_name: *const u16,
    _out_class: *mut u8,
) -> i32 {
    0
}

extern "win64" fn user32_set_timer(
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

extern "win64" fn user32_kill_timer(hwnd: u64, u_id_event: u64) -> i32 {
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

extern "win64" fn user32_get_queue_status(flags: u32) -> u32 {
    let cur_tid = linux_host::platform::syscall::sys_gettid();
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.pump_expired_timers_for_tid(cur_tid);
    let has_msg = guard.has_pending_msg_for_tid(cur_tid);
    if has_msg {
        let qs_bits = 0x0008u32 | 0x0010u32; // QS_POSTMESSAGE | QS_TIMER
        let bits = qs_bits & flags;
        (bits << 16) | bits
    } else {
        0
    }
}

extern "win64" fn user32_invalidate_rect(_hwnd: u64, _rect: *const RectLayout, _erase: i32) -> i32 {
    1
}

extern "win64" fn user32_load_cursor_w(_instance: u64, cursor_name: u64) -> u64 {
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

fn poll_wait_handles_nonblocking(count: u32, handles: *const u64) -> Option<u32> {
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

extern "win64" fn user32_msg_wait_for_multiple_objects_ex(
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

extern "win64" fn user32_send_input(_count: u32, _inputs: *const u8, _size: i32) -> u32 {
    0
}

extern "win64" fn user32_set_process_dpi_aware() -> i32 {
    1
}

extern "win64" fn user32_unregister_class_a(_class_name: *const u8, _instance: u64) -> i32 {
    1
}

extern "win64" fn user32_window_from_dc(hdc: u64) -> u64 {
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

fn resolve_user32_wave3b(name: &str) -> Option<usize> {
    let raw = match name {
        "CreateWindowExA" => (user32_create_window_ex_a as *const ()).addr(),
        "GetClassInfoW" => (user32_get_class_info_w as *const ()).addr(),
        "GetQueueStatus" => (user32_get_queue_status as *const ()).addr(),
        "InvalidateRect" => (user32_invalidate_rect as *const ()).addr(),
        "LoadCursorW" => (user32_load_cursor_w as *const ()).addr(),
        "MsgWaitForMultipleObjectsEx" => {
            (user32_msg_wait_for_multiple_objects_ex as *const ()).addr()
        }
        "PostMessageW" => (user32_post_message_w as *const ()).addr(),
        "SendInput" => (user32_send_input as *const ()).addr(),
        "SetProcessDPIAware" => (user32_set_process_dpi_aware as *const ()).addr(),
        "UnregisterClassA" => (user32_unregister_class_a as *const ()).addr(),
        "WindowFromDC" => (user32_window_from_dc as *const ()).addr(),
        "KillTimer" => (user32_kill_timer as *const ()).addr(),
        "SetTimer" => (user32_set_timer as *const ()).addr(),
        "DestroyCursor" | "DestroyIcon" => (user32_destroy_icon as *const ()).addr(),
        "AllowSetForegroundWindow" | "SetWindowTextW" | "TrackMouseEvent" => {
            (user32_ret_one as *const ()).addr()
        }
        "SystemParametersInfoW" => (user32_system_parameters_info_w as *const ()).addr(),
        "ClipCursor" => (user32_clip_cursor as *const ()).addr(),
        "GetClipCursor" => (user32_get_clip_cursor as *const ()).addr(),
        "DragDetect" => (user32_drag_detect as *const ()).addr(),
        "SwapMouseButton" => (user32_swap_mouse_button as *const ()).addr(),
        "RegisterRawInputDevices" => (user32_register_raw_input_devices as *const ()).addr(),
        "CallNextHookEx" => (u32_stub_call_next_hook as *const ()).addr(),
        "CallWindowProcW" => (user32_call_window_proc_w as *const ()).addr(),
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
        "GetRawInputBuffer" => (user32_get_raw_input_buffer as *const ()).addr(),
        "GetRawInputData" => (user32_get_raw_input_data as *const ()).addr(),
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
        "SetWindowsHookExW" => (u32_stub_set_win_hook as *const ()).addr(),
        "ShowCursor" => (user32_show_cursor as *const ()).addr(),
        "ShowWindow" => (user32_show_window as *const ()).addr(),
        "TranslateMessage" => (user32_translate_message as *const ()).addr(),
        "UnhookWindowsHookEx" => (u32_stub_unhook_win_hook as *const ()).addr(),
        "UnregisterClassW" => (user32_unregister_class_w as *const ()).addr(),
        "UnregisterDeviceNotification" => (user32_unregister_device_notification as *const ()).addr(),
        "UnregisterPowerSettingNotification" => (u32_stub_unreg_pwr_notif as *const ()).addr(),
        "UpdateWindow" => (user32_update_window as *const ()).addr(),
        "ValidateRect" => (user32_validate_rect as *const ()).addr(),
        "wsprintfW" => (user32_wsprintf_w as *const ()).addr(),
        _ => return crate::user32_wave5b::resolve_user32_wave5b_symbol(name),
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

#[cfg(test)]
mod tests {
    use super::*;
    use windows_runtime::symbols::GRAPHICS_BASE_SYMBOLS;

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
        for entry in &GRAPHICS_BASE_SYMBOLS {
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

    #[test]
    fn user32_and_gdi32_resolve_every_wave_three_b_symbol() {
        let reg = SymbolRegistry::net_media();
        let mut u32_count = 0usize;
        let mut g32_count = 0usize;
        for entry in &windows_runtime::symbols::NET_MEDIA_SYMBOLS {
            if entry.library == "user32.dll" {
                assert!(
                    resolve_user32_symbol(SymbolLookup::Name(entry.name)).is_some(),
                    "missing user32 symbol: {}",
                    entry.name
                );
                u32_count += 1;
            } else if entry.library == "gdi32.dll" {
                assert!(
                    crate::win32::gdi32::resolve_gdi32_symbol(SymbolLookup::Name(entry.name))
                        .is_some(),
                    "missing gdi32 symbol: {}",
                    entry.name
                );
                g32_count += 1;
            }
        }
        let _ = reg;
        assert_eq!(u32_count, 136);
        assert_eq!(g32_count, 33);
    }

    extern "win64" fn reentrant_test_wndproc(
        hwnd: u64,
        msg: u32,
        wp: u64,
        _lp: i64,
    ) -> i64 {
        let tag = user32_get_window_long_ptr_w(hwnd, -21);
        if msg == 0x0401 {
            user32_post_quit_message(i32::try_from(wp).unwrap_or(0));
            return i64::from_ne_bytes(tag.to_ne_bytes());
        }
        0
    }

    #[test]
    fn user32_dispatch_message_invokes_wndproc_without_holding_lock_allowing_reentrant_get_window_long()
    {
        let cls_name: [u16; 9] = [
            b'R' as u16, b'e' as u16, b'e' as u16, b'n' as u16, b't' as u16, b'r' as u16,
            b'y' as u16, b'1' as u16, 0,
        ];
        let hwnd = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut name_vec = SmallVec::<[u16; 64]>::new();
            name_vec.extend_from_slice(&cls_name[..8]);
            let _ = g.registry.register_class(WindowClassRecord {
                class_name: name_vec.clone(),
                window_proc: u64::try_from((reentrant_test_wndproc as *const ()).addr()).unwrap_or(0),
                instance: 0,
                style: 0,
                cls_extra: 0,
                wnd_extra: 0,
            });
            let rect = RectLayout {
                left: 0,
                top: 0,
                right: 64,
                bottom: 64,
            };
            let h = g.registry.create_window(
                &name_vec,
                &name_vec,
                0,
                0,
                rect,
                rect,
                0,
                0,
            );
            if let Some(hw) = h {
                let _ = g.registry.set_window_long(hw, -21, 0xCAFE_BABE);
                hw.0
            } else {
                0
            }
        };
        assert_ne!(hwnd, 0);
        // SendMessageW reentrant memanggil GetWindowLongPtrW + PostQuitMessage(7)
        assert_eq!(user32_send_message_w(hwnd, 0x0401, 7, 0), 0xCAFE_BABE);
        let mut msg = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut msg, 0, 0, 0, 1), 1);
        assert_eq!(msg.message, WM_QUIT);
        assert_eq!(msg.w_param, 7);
        // DispatchMessageW juga tidak deadlock
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.msg_queue.push(MsgLayout {
                hwnd,
                message: 0x0401,
                padding0: 0,
                w_param: 9,
                l_param: 0,
                time: 0,
                pt: PointLayout::default(),
                padding1: 0,
            });
        }
        let mut m2 = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut m2, hwnd, 0, 0, 1), 1);
        assert_eq!(user32_dispatch_message_w(&m2), 0xCAFE_BABE);
        let mut m3 = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut m3, 0, 0, 0, 1), 1);
        assert_eq!(m3.message, WM_QUIT);
        assert_eq!(m3.w_param, 9);
    }

    #[test]
    fn user32_register_class_w_and_destroy_window_clear_stale_focus() {
        let cls_name: [u16; 7] = [b'W' as u16, b'C' as u16, b'l' as u16, b's' as u16, b'1' as u16, b'W' as u16, 0];
        let wc = WndClassWLayout {
            style: 0,
            padding0: 0,
            wnd_proc: u64::try_from((reentrant_test_wndproc as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
        };
        assert_ne!(user32_register_class_w(&wc), 0);
        let hwnd = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut nv = SmallVec::<[u16; 64]>::new();
            nv.extend_from_slice(&cls_name[..6]);
            assert!(g.registry.find_class(&nv).is_some());
            let r = RectLayout { left: 0, top: 0, right: 32, bottom: 32 };
            g.registry.create_window(&nv, &nv, 0, 0, r, r, 0, 0).map(|h| h.0).unwrap_or(0)
        };
        assert_ne!(hwnd, 0);
        let _ = user32_set_focus(hwnd);
        let _ = user32_set_foreground_window(hwnd);
        assert_eq!(user32_get_focus(), hwnd);
        assert_eq!(user32_destroy_window(hwnd), 1);
        assert_ne!(user32_get_focus(), hwnd);
        assert_ne!(user32_get_active_window(), hwnd);
    }

    #[test]
    fn user32_raw_input_mouse_and_clip_cursor_fallback_without_compositor_globals() {
        assert_eq!(core::mem::size_of::<RawInputHeaderLayout>(), 24);
        assert_eq!(core::mem::size_of::<RawMouseLayout>(), 24);
        assert_eq!(core::mem::size_of::<RawInputMouseLayout>(), 48);
        assert_eq!(core::mem::offset_of!(RawInputMouseLayout, mouse), 24);

        let dev = RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 2,
            dw_flags: 0,
            hwnd_target: 0,
        };
        assert_eq!(
            user32_register_raw_input_devices(&dev, 1, 16),
            1
        );

        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.raw_input_store.push_back((
                1,
                0,
                RawInputPacket::Mouse(RawMousePacket {
                    dx: 12,
                    dy: -7,
                    button_flags: 0,
                    button_data: 0,
                    time_ms: 42,
                }),
            ));
        }

        let mut raw = RawInputMouseLayout::default();
        let mut size = u32::try_from(core::mem::size_of::<RawInputMouseLayout>()).unwrap_or(0);
        let written = user32_get_raw_input_data(
            1,
            RID_INPUT,
            (&mut raw as *mut RawInputMouseLayout).cast::<u8>(),
            &mut size,
            24,
        );
        assert_eq!(written, 48);
        assert_eq!(raw.header.dw_type, RIM_TYPEMOUSE);
        assert_eq!(raw.mouse.us_flags, MOUSE_MOVE_RELATIVE);
        assert_eq!(raw.mouse.l_last_x, 12);
        assert_eq!(raw.mouse.l_last_y, -7);

        let clip = RectLayout {
            left: 10,
            top: 10,
            right: 200,
            bottom: 200,
        };
        assert_eq!(user32_clip_cursor(&clip), 1);
        assert_eq!(user32_clip_cursor(core::ptr::null()), 1);
        // Semantik Win32 ShowCursor: counter awal 0 (terlihat), FALSE -> -1 (tersembunyi), TRUE -> 0.
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.pointer_fsm = windows_runtime::input::input_fabric::PointerModeMachine::new();
        }
        assert_eq!(user32_show_cursor(0), -1);
        assert_eq!(user32_show_cursor(1), 0);

        // RID_HEADER mengembalikan 24 byte header mouse tanpa mengonsumsi antrean.
        let mut hdr = RawInputHeaderLayout {
            dw_type: 99,
            dw_size: 0,
            h_device: 0,
            w_param: 0,
        };
        let mut hdr_sz = 24u32;
        assert_eq!(
            user32_get_raw_input_data(
                1,
                0x1000_0005,
                (&mut hdr as *mut RawInputHeaderLayout).cast::<u8>(),
                &mut hdr_sz,
                24,
            ),
            24
        );
        assert_eq!(hdr.dw_type, RIM_TYPEMOUSE);
        assert_eq!(hdr.dw_size, 48);
    }

    #[test]
    fn user32_focus_loss_and_destroy_window_release_pointer_lock() {
        let mut state = User32State::new_for_test();
        let cls: SmallVec<[u16; 64]> = SmallVec::from_slice(&[b'L' as u16, b'k' as u16]);
        state.registry.register_class(WindowClassRecord {
            class_name: cls.clone(),
            window_proc: 0,
            instance: 0,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        });
        let r = RectLayout { left: 0, top: 0, right: 64, bottom: 64 };
        let Some(hwnd) = state.registry.create_window(&cls, &cls, 0, 0, r, r, 0, 0).map(|h| h.0)
        else {
            panic!("failed to create test window");
        };
        state.active_hwnd = hwnd;
        state.focus_hwnd = hwnd;
        state.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 32,
            top: 32,
            right: 32,
            bottom: 32,
        }));
        state.locked_hwnd = hwnd;

        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::FocusLost);
        assert_eq!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Free);
        assert_eq!(state.locked_hwnd, 0);

        state.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 32,
            top: 32,
            right: 32,
            bottom: 32,
        }));
        state.locked_hwnd = hwnd;
        release_pointer_lock_for_hwnd(&mut state, hwnd);
        assert_eq!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Free);
        assert_eq!(state.locked_hwnd, 0);
    }

    #[test]
    fn user32_peek_message_w_resolves_and_wsprintf_w_terminates() {
        assert!(resolve_user32_symbol(SymbolLookup::Name("PeekMessageW")).is_some());
        let mut src = [b'A' as u16; 600];
        src[599] = 0;
        let mut dst = [0x1111u16; 520];
        let written = user32_wsprintf_w(dst.as_mut_ptr(), src.as_ptr());
        assert_eq!(written, 511);
        assert_eq!(dst[511], 0);
    }

    #[test]
    fn user32_message_box_formats_title_and_text_and_returns_idok() {
        assert_eq!(
            format_message_box_line("Fatal", "Test body"),
            "[MSGBOX] \"Fatal\": \"Test body\""
        );
        let title = b"Title\0";
        let body = b"Body\0";
        assert_eq!(u32_message_box_a(0, body.as_ptr(), title.as_ptr(), 0), 1);
    }

    #[test]
    fn user32_wave4c_enum_thread_windows_send_callback_and_wvsprintf_a() {
        for sym in ["EnumThreadWindows", "SendMessageCallbackW", "wvsprintfA"] {
            assert!(
                resolve_user32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing user32 wave4c symbol: {sym}"
            );
        }
        let Some(va) = resolve_user32_symbol(SymbolLookup::Name("wvsprintfA")) else {
            panic!("missing wvsprintfA");
        };
        // SAFETY: Signature `wvsprintfA(LPSTR, LPCSTR, va_list) -> int`.
        let wvs: extern "win64" fn(*mut u8, *const u8, *const u64) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va.as_u64()).unwrap_or(0),
            ))
        };
        let mut out = [0u8; 64];
        let label = c"ok";
        let args: [u64; 3] = [42, 0xAB, u64::try_from(label.as_ptr().addr()).unwrap_or(0)];
        let n = wvs(
            out.as_mut_ptr(),
            c"id=%d hex=%x str=%s".as_ptr().cast::<u8>(),
            args.as_ptr(),
        );
        assert_eq!(&out[..usize::try_from(n).unwrap_or(0)], b"id=42 hex=ab str=ok");
        assert_eq!(out[usize::try_from(n).unwrap_or(0)], 0);
    }

    #[test]
    fn user32_get_class_name_a_and_w_return_registered_class_name() {
        let Some(va_a) = resolve_user32_symbol(SymbolLookup::Name("GetClassNameA")) else {
            panic!("missing user32.dll!GetClassNameA");
        };
        let Some(va_w) = resolve_user32_symbol(SymbolLookup::Name("GetClassNameW")) else {
            panic!("missing user32.dll!GetClassNameW");
        };
        // SAFETY: Signature `GetClassNameA/W(HWND, LPSTR/LPWSTR, int) -> int`.
        let get_a: extern "win64" fn(u64, *mut u8, i32) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va_a.as_u64()).unwrap_or(0),
            ))
        };
        // SAFETY: Signature `GetClassNameW(HWND, LPWSTR, int) -> int`.
        let get_w: extern "win64" fn(u64, *mut u16, i32) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va_w.as_u64()).unwrap_or(0),
            ))
        };
        let cls_w: [u16; 9] = [
            b'T' as u16, b'e' as u16, b's' as u16, b't' as u16, b'C' as u16, b'l' as u16,
            b's' as u16, b'1' as u16, 0,
        ];
        let rect = RectLayout {
            left: 0,
            top: 0,
            right: 100,
            bottom: 100,
        };
        let hwnd = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let _atom = g.registry.register_class(WindowClassRecord {
                class_name: SmallVec::from_slice(&cls_w[..8]),
                window_proc: 0,
                instance: 0,
                style: 0,
                cls_extra: 0,
                wnd_extra: 0,
            });
            let Some(hwnd) = g
                .registry
                .create_window(&cls_w[..8], &[], 0, 0, rect, rect, 0, 0)
            else {
                panic!("create window failed");
            };
            hwnd.0
        };
        let mut buf_a = [0xFFu8; 16];
        assert_eq!(get_a(hwnd, buf_a.as_mut_ptr(), 16), 8);
        assert_eq!(&buf_a[..9], b"TestCls1\0");

        let mut buf_w = [0xFFFFu16; 16];
        assert_eq!(get_w(hwnd, buf_w.as_mut_ptr(), 16), 8);
        assert_eq!(&buf_w[..9], &cls_w);

        let mut small_a = [0xFFu8; 5];
        assert_eq!(get_a(hwnd, small_a.as_mut_ptr(), 5), 4);
        assert_eq!(&small_a, b"Test\0");

        let mut small_w = [0xFFFFu16; 5];
        assert_eq!(get_w(hwnd, small_w.as_mut_ptr(), 5), 4);
        assert_eq!(
            &small_w[..5],
            &[b'T' as u16, b'e' as u16, b's' as u16, b't' as u16, 0]
        );
        assert_eq!(get_a(0, small_a.as_mut_ptr(), 5), 0);
        assert_eq!(get_w(0, small_w.as_mut_ptr(), 5), 0);
        assert_eq!(get_a(hwnd, core::ptr::null_mut(), 5), 0);
        assert_eq!(get_a(hwnd, small_a.as_mut_ptr(), 0), 0);

        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _ = g.registry.destroy_window(WindowHandle(hwnd));
    }

    #[test]
    fn user32_system_parameters_info_w_populates_non_client_metrics() {
        let mut ncm = [0xAAu8; 504];
        assert_eq!(user32_system_parameters_info_w(0x0029, 504, ncm.as_mut_ptr(), 0), 1);
        assert_eq!(u32::from_le_bytes([ncm[0], ncm[1], ncm[2], ncm[3]]), 504);
        // lfMessageFont starts at offset 408: lfHeight=-12, lfWeight=400, face="DejaVu Sans".
        assert_eq!(i32::from_le_bytes([ncm[408], ncm[409], ncm[410], ncm[411]]), -12);
        assert_eq!(i32::from_le_bytes([ncm[424], ncm[425], ncm[426], ncm[427]]), 400);
        let first_ch = u16::from_le_bytes([ncm[436], ncm[437]]);
        assert_eq!(first_ch, b'D' as u16);
    }

    #[test]
    fn user32_system_parameters_info_w_enables_font_smoothing() {
        let mut enabled: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(0x004A, 0, core::ptr::from_mut(&mut enabled).cast(), 0),
            1
        );
        assert_eq!(enabled, 1, "SPI_GETFONTSMOOTHING must report TRUE");

        let mut smooth_type: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(
                0x200A,
                0,
                core::ptr::from_mut(&mut smooth_type).cast(),
                0
            ),
            1
        );
        assert_eq!(smooth_type, 1, "SPI_GETFONTSMOOTHINGTYPE must report FE_FONTSMOOTHINGSTANDARD");

        let mut contrast: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(
                0x200C,
                0,
                core::ptr::from_mut(&mut contrast).cast(),
                0
            ),
            1
        );
        assert_eq!(contrast, 1200, "SPI_GETFONTSMOOTHINGCONTRAST must report 1200");

        let mut orientation: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(
                0x2012,
                0,
                core::ptr::from_mut(&mut orientation).cast(),
                0
            ),
            1
        );
        assert_eq!(
            orientation, 1,
            "SPI_GETFONTSMOOTHINGORIENTATION must report FE_FONTSMOOTHINGORIENTATIONRGB"
        );

        // Null pointer must remain safe.
        assert_eq!(user32_system_parameters_info_w(0x004A, 0, core::ptr::null_mut(), 0), 0);
    }

    #[test]
    fn user32_wave5a_post_message_queue_status_load_cursor_and_all_11_symbols_resolve() {
        for sym in [
            "CreateWindowExA",
            "GetClassInfoW",
            "GetQueueStatus",
            "InvalidateRect",
            "LoadCursorW",
            "MsgWaitForMultipleObjectsEx",
            "PostMessageW",
            "SendInput",
            "SetProcessDPIAware",
            "UnregisterClassA",
            "WindowFromDC",
        ] {
            assert!(
                resolve_user32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing user32 wave5a symbol: {sym}"
            );
        }
        let cursor = user32_load_cursor_w(0, 32512);
        assert_ne!(cursor, 0);
        assert_eq!(user32_set_process_dpi_aware(), 1);
        assert_eq!(user32_post_message_w(0x100, 0x0401, 7, 9), 1);
        assert_ne!(user32_get_queue_status(0xFFFF) & 0x0008, 0);
        let mut msg = MsgLayout::default();
        assert_eq!(peek_message_inner(&mut msg, 0x100, 0x0401, 0x0401, 1), 1);
        assert_eq!(msg.message, 0x0401);
        assert_eq!(msg.w_param, 7);
        assert_eq!(msg.l_param, 9);

        // Finding #5: MsgWaitForMultipleObjectsEx memeriksa msg_queue juga saat count > 0,
        // dan tidak busy-spin saat queue kosong dengan INFINITE timeout.
        assert_eq!(user32_post_message_w(0x100, 0x0402, 1, 2), 1);
        let dummy_handle = 0x10u64;
        assert_eq!(
            user32_msg_wait_for_multiple_objects_ex(1, &dummy_handle, 0, 0xFFFF, 0),
            1 // WAIT_OBJECT_0 + count (1)
        );
        let mut drained = MsgLayout::default();
        assert_eq!(peek_message_inner(&mut drained, 0x100, 0x0402, 0x0402, 1), 1);
        let t0 = std::time::Instant::now();
        assert_eq!(
            user32_msg_wait_for_multiple_objects_ex(0, core::ptr::null(), u32::MAX, 0xFFFF, 0),
            0x0000_0102
        );
        assert!(
            t0.elapsed() >= std::time::Duration::from_millis(5),
            "expected bounded sleep instead of busy-spin on INFINITE"
        );
    }

    #[test]
    fn user32_wvsprintf_a_parses_width_precision_long_and_pointer_modifiers() {
        let mut out = [0u8; 128];
        let text = c"abcdef";
        let args: [u64; 5] = [
            0xAB,
            (-7i64).cast_unsigned(),
            u64::try_from(text.as_ptr().addr()).unwrap_or(0),
            0x1234_5678,
            0x1_0000_0001,
        ];
        let n = user32_wvsprintf_a(
            out.as_mut_ptr(),
            c"%08x %ld %.3s %p %% %I64x".as_ptr().cast::<u8>(),
            args.as_ptr(),
        );
        let written = usize::try_from(n).unwrap_or(0);
        assert_eq!(
            core::str::from_utf8(&out[..written]),
            Ok("000000ab -7 abc 0000000012345678 % 100000001")
        );
        assert_eq!(out[written], 0);
    }

    #[test]
    fn user32_enum_display_settings_w_stops_enumeration_past_mode_zero() {
        // SAFETY: `DevModeWLayout` hanya berisi array dan integer primitif yang valid diinisialisasi nol.
        let mut dm: DevModeWLayout = unsafe { core::mem::zeroed() };
        assert_eq!(user32_enum_display_settings_w(core::ptr::null(), 0, &mut dm), 1);
        assert!(dm.dm_pels_width > 0 && dm.dm_pels_height > 0);
        assert_eq!(
            user32_enum_display_settings_w(core::ptr::null(), u32::MAX, &mut dm),
            1
        );
        assert_eq!(
            user32_enum_display_settings_w(core::ptr::null(), u32::MAX - 1, &mut dm),
            1
        );
        assert_eq!(user32_enum_display_settings_w(core::ptr::null(), 1, &mut dm), 0);
        assert_eq!(user32_enum_display_settings_w(core::ptr::null(), 2, &mut dm), 0);
    }

    #[test]
    fn user32_display_devices_monitor_info_ex_window_placement_and_message_only_isolation() {
        // 1. GetMonitorInfoW (MONITORINFOEXW, cbSize=104) dan GetMonitorInfoA (MONITORINFOEXA, cbSize=72) menulis `\\.\DISPLAY1`.
        let mut miw = [0u8; 104];
        miw[0..4].copy_from_slice(&104u32.to_le_bytes());
        assert_eq!(
            user32_get_monitor_info_w(PRIMARY_MONITOR_HANDLE, miw.as_mut_ptr().cast::<MonitorInfoLayout>()),
            1
        );
        let dev_w: Vec<u16> = miw[40..66]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        assert_eq!(String::from_utf16_lossy(&dev_w), r"\\.\DISPLAY1");

        let mut mia = [0u8; 72];
        mia[0..4].copy_from_slice(&72u32.to_le_bytes());
        assert_eq!(
            user32_get_monitor_info_a(PRIMARY_MONITOR_HANDLE, mia.as_mut_ptr().cast::<MonitorInfoLayout>()),
            1
        );
        assert_eq!(&mia[40..53], b"\\\\.\\DISPLAY1\0");

        // 2. EnumDisplayDevicesA & EnumDisplayDevicesW mengembalikan adapter & monitor index 0 dan 0 untuk index > 0.
        let mut dda = DisplayDeviceALayout {
            cb: 424,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_a(core::ptr::null(), 0, &mut dda, 0), 1);
        assert_eq!(&dda.device_name[..13], b"\\\\.\\DISPLAY1\0");
        assert_eq!(dda.state_flags, 0x0000_0005);
        assert_eq!(user32_enum_display_devices_a(core::ptr::null(), 1, &mut dda, 0), 0);
        assert_eq!(
            user32_enum_display_devices_a(c"\\\\.\\DISPLAY1".as_ptr().cast::<u8>(), 0, &mut dda, 0),
            1
        );
        assert_eq!(&dda.device_name[..22], b"\\\\.\\DISPLAY1\\Monitor0\0");

        let mut ddw = DisplayDeviceWLayout {
            cb: 840,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_w(core::ptr::null(), 0, &mut ddw, 0), 1);
        assert_eq!(ddw.state_flags, 0x0000_0005);
        assert_eq!(user32_enum_display_devices_w(core::ptr::null(), 1, &mut ddw, 0), 0);

        // 3. Message-only window & hidden 1x1 window tidak menimpa GetForegroundWindow, tetap menerima WM_CREATE,
        //    serta GetWindowPlacement + ShowWindow mengirim WM_SHOWWINDOW/WM_SIZE/WM_ACTIVATEAPP/WM_ACTIVATE/WM_SETFOCUS.
        static SEEN_MSGS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        extern "win64" fn tracking_wndproc(_hwnd: u64, msg: u32, _wp: u64, _lp: i64) -> i64 {
            SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).push(msg);
            0
        }
        SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let cls_name: Vec<u16> = "M5DispTestCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((tracking_wndproc as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);

        // Buat hidden 1x1 window: tidak perlu Wayland surface, tetap memanggil WM_CREATE (0x0001).
        let hidden_hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0, // tanpa WS_VISIBLE
            10,
            20,
            1,
            1,
            0,
            0,
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(hidden_hwnd, 0);
        assert!(SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).contains(&0x0001));

        // GetWindowPlacement mengisi length=44, show_cmd=1, dan rc_normal_position.
        let mut wp = WindowPlacementLayout {
            length: 44,
            ..Default::default()
        };
        assert_eq!(user32_get_window_placement(hidden_hwnd, &mut wp), 1);
        assert_eq!(wp.show_cmd, 1);
        assert_eq!(wp.rc_normal_position.left, 10);
        assert_eq!(wp.rc_normal_position.top, 20);
        assert_eq!(user32_get_window_placement(0, &mut wp), 0);

        // ShowWindow(SW_SHOW) mengirim WM_SHOWWINDOW(0x18), WM_SIZE(0x05), WM_ACTIVATEAPP(0x1C), WM_ACTIVATE(0x06), WM_SETFOCUS(0x07).
        SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert_eq!(user32_show_window(hidden_hwnd, 5), 1);
        assert_eq!(user32_get_foreground_window(), hidden_hwnd);
        {
            let seen = SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner());
            for expected in [0x0018u32, 0x0005, 0x001C, 0x0006, 0x0007] {
                assert!(seen.contains(&expected), "missing msg 0x{expected:04x} in {seen:?}");
            }
        }

        // Message-only window (parent = HWND_MESSAGE = -3) tidak boleh mencuri foreground window!
        let msg_only_hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0x1000_0000,
            0,
            0,
            64,
            64,
            0xFFFF_FFFF_FFFF_FFFDu64,
            0,
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(msg_only_hwnd, 0);
        assert_eq!(user32_get_foreground_window(), hidden_hwnd);
        // ShowWindow pada message-only window juga tidak boleh mencuri foreground window.
        assert_eq!(user32_show_window(msg_only_hwnd, 5), 1);
        assert_eq!(user32_get_foreground_window(), hidden_hwnd);

        // Validasi batas ukuran `cb_size`/`cb` & nama perangkat tidak dikenal pada Monitor/Display API.
        let mut short_mi = MonitorInfoLayout {
            cb_size: 20,
            ..Default::default()
        };
        assert_eq!(user32_get_monitor_info_w(PRIMARY_MONITOR_HANDLE, &mut short_mi), 0);
        assert_eq!(user32_get_monitor_info_a(PRIMARY_MONITOR_HANDLE, &mut short_mi), 0);
        let mut short_dda = DisplayDeviceALayout {
            cb: 100,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_a(core::ptr::null(), 0, &mut short_dda, 0), 0);
        let mut ok_dda = DisplayDeviceALayout {
            cb: 424,
            ..Default::default()
        };
        assert_eq!(
            user32_enum_display_devices_a(c"\\\\.\\DISPLAY99".as_ptr().cast::<u8>(), 0, &mut ok_dda, 0),
            0
        );
        let mut short_ddw = DisplayDeviceWLayout {
            cb: 100,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_w(core::ptr::null(), 0, &mut short_ddw, 0), 0);
        let bad_disp_w: Vec<u16> = "\\\\.\\DISPLAY99\0".encode_utf16().collect();
        let mut ok_ddw = DisplayDeviceWLayout {
            cb: 840,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_w(bad_disp_w.as_ptr(), 0, &mut ok_ddw, 0), 0);

        assert_eq!(user32_destroy_window(msg_only_hwnd), 1);
        assert_eq!(user32_destroy_window(hidden_hwnd), 1);
    }

    #[test]
    fn user32_set_window_pos_dispatches_wm_size_when_resized() {
        static SIZE_EVENTS: std::sync::Mutex<Vec<(u32, i64, i32, i32)>> =
            std::sync::Mutex::new(Vec::new());
        extern "win64" fn resize_wndproc(hwnd: u64, msg: u32, _wp: u64, lp: i64) -> i64 {
            if msg == WM_SIZE {
                // Re-entrancy check: `GetClientRect` acquires `state_lock()`, proving the lock was released.
                let mut rc = RectLayout::default();
                let _ = user32_get_client_rect(hwnd, &mut rc);
                SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).push((
                    msg,
                    lp,
                    rc.right - rc.left,
                    rc.bottom - rc.top,
                ));
            }
            0
        }

        SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let cls_name: Vec<u16> = "M5ResizeTestCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((resize_wndproc as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);

        let hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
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
        );
        assert_ne!(hwnd, 0);
        SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clear();

        // SetWindowPos tanpa SWP_NOSIZE harus mengirim WM_SIZE(1920, 1080).
        assert_eq!(user32_set_window_pos(hwnd, 0, 0, 0, 1920, 1080, 0x0150), 1);
        {
            let evs = SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner());
            let expected_lp = (1080i64 << 16) | 1920i64;
            assert_eq!(evs.as_slice(), &[(WM_SIZE, expected_lp, 1920, 1080)]);
        }

        // SetWindowPos dengan SWP_NOSIZE tidak boleh mengirim WM_SIZE.
        SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert_eq!(
            user32_set_window_pos(hwnd, 0, 10, 20, 800, 600, SWP_NOSIZE),
            1
        );
        assert!(SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

        assert_eq!(user32_destroy_window(hwnd), 1);
    }

    #[test]
    fn user32_pointer_motion_and_buttons_scale_logical_coords_and_pack_lparam() {
        let scale_125 = crate::backend::wayland::FractionalScale120::from_raw_or_unity(150);
        // Tengah layar logis 1536x864 @ 1.25x -> tepat tengah fisik 1920x1080 = (960, 540).
        let mid = map_logical_pointer_to_client(768.0, 432.0, scale_125, 1920, 1080);
        assert_eq!(mid, PointLayout { x: 960, y: 540 });
        // Koordinat negatif dan melewati batas tepi harus di-clamp ke [0, w-1] x [0, h-1].
        let neg = map_logical_pointer_to_client(-10.0, -5.0, scale_125, 1920, 1080);
        assert_eq!(neg, PointLayout { x: 0, y: 0 });
        let over = map_logical_pointer_to_client(1600.0, 900.0, scale_125, 1920, 1080);
        assert_eq!(over, PointLayout { x: 1919, y: 1079 });

        // `WM_LBUTTONDOWN` wajib membawa `l_param = (y << 16) | x` sesuai `cursor_pos`.
        let mut state = User32State::new_empty();
        state.cursor_pos = PointLayout { x: 960, y: 540 };
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 42,
            },
        );
        let Some(msg) = state.msg_queue.peek(0, 0, 0, 1) else {
            panic!("expected WM_LBUTTONDOWN message");
        };
        assert_eq!(msg.message, WM_LBUTTONDOWN);
        assert_eq!(msg.l_param, (540i64 << 16) | 960i64);

        // `primary_output_dimensions` mengembalikan dimensi positif dan konsisten dengan `GetSystemMetrics`.
        let (w, h) = primary_output_dimensions();
        assert!(w > 0 && h > 0);
        assert_eq!(user32_get_system_metrics(0), w);
        assert_eq!(user32_get_system_metrics(1), h);
    }

    #[test]
    fn user32_pointer_motion_resolves_scale_via_native_id_not_hwnd() {
        let mut registry = WindowRegistry::new();
        let rect = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        let cls_utf16: Vec<u16> = "ScaleTestCls".encode_utf16().collect();
        let title_utf16: Vec<u16> = "Test".encode_utf16().collect();
        let cls_rec = windows_runtime::input::window_types::WindowClassRecord {
            class_name: smallvec::SmallVec::from_slice(&cls_utf16),
            window_proc: 0,
            instance: 0,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        };
        assert_ne!(registry.register_class(cls_rec), 0);
        let Some(hwnd) = registry.create_window(
            &cls_utf16,
            &title_utf16,
            0,
            0,
            rect,
            rect,
            0,
            7,
        ) else {
            panic!("failed to register test window");
        };
        assert_ne!(hwnd.0, 7);
        // `windows` di-key oleh `native_id` (7), bukan `hwnd` (0x10010+).
        assert_eq!(lookup_native_window_id(&registry, hwnd.0), Some(7));
        assert_eq!(lookup_native_window_id(&registry, 0xDEAD), None);

        // Integrasi end-to-end dengan jendela Wayland live jika tersedia.
        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Ok(mut conn) = WaylandConnection::connect()
            && let Ok(wl_win) = conn.create_window("ptr-scale-test", 1920, 1080)
        {
            let expected_scale = wl_win.scale_120();
            let mut state = User32State::new_empty();
            let live_cls: Vec<u16> = "PtrLiveCls".encode_utf16().collect();
            let live_title: Vec<u16> = "Live".encode_utf16().collect();
            let live_rec = windows_runtime::input::window_types::WindowClassRecord {
                class_name: smallvec::SmallVec::from_slice(&live_cls),
                window_proc: 0,
                instance: 0,
                style: 0,
                cls_extra: 0,
                wnd_extra: 0,
            };
            assert_ne!(state.registry.register_class(live_rec), 0);
            let Some(live_hwnd) =
                state
                    .registry
                    .create_window(&live_cls, &live_title, 0, 0, rect, rect, 0, 42)
            else {
                conn.destroy_window(wl_win);
                panic!("failed to register live window");
            };
            state.windows.push((42, wl_win));
            apply_wayland_event_to_state(
                &mut state,
                live_hwnd.0,
                WaylandInputEvent::PointerMotion {
                    x: 768.0,
                    y: 432.0,
                    time_ms: 99,
                },
            );
            let expected_x = logical_coord_to_physical(768.0, expected_scale).clamp(0, 1919);
            let expected_y = logical_coord_to_physical(432.0, expected_scale).clamp(0, 1079);
            assert_eq!(
                state.cursor_pos,
                PointLayout {
                    x: expected_x,
                    y: expected_y,
                }
            );
            if let Some((_, win)) = state.windows.pop() {
                conn.destroy_window(win);
            }
        }
    }

    #[test]
    fn user32_evdev_table_maps_all_oem_navigation_modifiers_and_numpad() {
        let cases: &[(u32, u8)] = &[
            (12, 0xBD), // -
            (13, 0xBB), // =
            (26, 0xDB), // [
            (27, 0xDD), // ]
            (39, 0xBA), // ;
            (40, 0xDE), // '
            (41, 0xC0), // `
            (43, 0xDC), // \
            (51, 0xBC), // ,
            (52, 0xBE), // .
            (53, 0xBF), // /
            (86, 0xE2), // ISO 102nd (< / > / |)
            (29, 0xA2), // LCtrl
            (97, 0xA3), // RCtrl
            (42, 0xA0), // LShift
            (54, 0xA1), // RShift
            (56, 0xA4), // LAlt
            (100, 0xA5), // RAlt
            (125, 0x5B), // LWin
            (126, 0x5C), // RWin
            (58, 0x14),  // CapsLock
            (69, 0x90),  // NumLock
            (70, 0x91),  // ScrollLock
            (102, 0x24), // Home
            (104, 0x21), // PageUp
            (107, 0x23), // End
            (109, 0x22), // PageDown
            (110, 0x2D), // Insert
            (111, 0x2E), // Delete
            (55, 0x6A),  // Numpad *
            (71, 0x67),  // Numpad 7
            (72, 0x68),  // Numpad 8
            (73, 0x69),  // Numpad 9
            (74, 0x6D),  // Numpad -
            (75, 0x64),  // Numpad 4
            (76, 0x65),  // Numpad 5
            (77, 0x66),  // Numpad 6
            (78, 0x6B),  // Numpad +
            (79, 0x61),  // Numpad 1
            (80, 0x62),  // Numpad 2
            (81, 0x63),  // Numpad 3
            (82, 0x60),  // Numpad 0
            (83, 0x6E),  // Numpad .
            (96, 0x0D),  // Numpad Enter
            (98, 0x6F),  // Numpad /
        ];
        for &(evdev, expected_vk) in cases {
            let Some(m) = evdev_to_key_mapping(evdev) else {
                panic!("missing evdev mapping for {evdev}");
            };
            assert_eq!(m.vk, expected_vk, "wrong VK for evdev {evdev}");
            assert_ne!(m.scan_code, 0, "missing scan code for evdev {evdev}");
        }
    }

    #[test]
    fn user32_keyboard_handles_shift_symbols_ctrl_a_altgr_and_lparam() {
        let mut state = User32State::new_empty();
        // Fallback US QWERTY saat `text_utf32: None`: '.', ',', Shift+2 -> '@', Shift+a -> 'A'.
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 52,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let _ = state.msg_queue.peek(0, 0, 0, 1);
        let Some(dot_char) = state.msg_queue.peek(0, 0, 0, 1) else {
            panic!("expected WM_CHAR('.')");
        };
        assert_eq!(dot_char.message, WM_CHAR);
        assert_eq!(dot_char.w_param, u64::from(b'.'));

        // Shift + 2 -> '@'
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 42,
                pressed: true,
                time_ms: 2,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        assert_eq!(state.kbd_bytes[0xA0], 0x80);
        assert_eq!(state.kbd_bytes[0x10], 0x80);
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 3,
                pressed: true,
                time_ms: 3,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        while state.msg_queue.peek(0, 0, 0, 1).is_some_and(|m| m.message != WM_CHAR) {}
        let mut state2 = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state2,
            0x10010,
            WaylandInputEvent::Key {
                key: 42,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        apply_wayland_event_to_state(
            &mut state2,
            0x10010,
            WaylandInputEvent::Key {
                key: 3,
                pressed: true,
                time_ms: 2,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let mut saw_at = false;
        while let Some(m) = state2.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_CHAR && m.w_param == u64::from(b'@') {
                saw_at = true;
            }
        }
        assert!(saw_at, "expected Shift+2 -> WM_CHAR('@')");

        // CapsLock + 'a' -> 'A'
        let mut state_caps = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_caps,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    caps_lock: true,
                    ..ModifierFlags::default()
                },
            },
        );
        apply_wayland_event_to_state(
            &mut state_caps,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let mut saw_upper_a = false;
        while let Some(m) = state_caps.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_CHAR && m.w_param == u64::from(b'A') {
                saw_upper_a = true;
            }
        }
        assert!(saw_upper_a, "expected CapsLock + a -> WM_CHAR('A')");

        // Ctrl + A: VK_LCONTROL & VK_CONTROL aktif, l_param berisi scan code, WM_CHAR == 0x01.
        let mut state_ctrl = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_ctrl,
            0x10010,
            WaylandInputEvent::Key {
                key: 29,
                pressed: true,
                time_ms: 10,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        assert_eq!(state_ctrl.kbd_bytes[0xA2], 0x80);
        assert_eq!(state_ctrl.kbd_bytes[0x11], 0x80);
        assert!(state_ctrl.key_state.key_state(0x11) < 0);
        assert!(state_ctrl.key_state.key_state(0xA2) < 0);
        apply_wayland_event_to_state(
            &mut state_ctrl,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 11,
                key_text: XkbKeyText::Char(u32::from(b'a')),
            },
        );
        apply_wayland_event_to_state(
            &mut state_ctrl,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: false,
                time_ms: 12,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let mut saw_ctrl_a_char = false;
        let mut saw_plain_a = false;
        let mut saw_keydown_lp = false;
        let mut saw_keyup_lp = false;
        while let Some(m) = state_ctrl.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_KEYDOWN && m.w_param == u64::from(b'A') {
                assert_eq!(m.l_param & 0xFFFF, 1);
                assert_eq!((m.l_param >> 16) & 0xFF, 0x1E);
                saw_keydown_lp = true;
            }
            if m.message == WM_KEYUP && m.w_param == u64::from(b'A') {
                assert_eq!(m.l_param & 0xC000_0000, 0xC000_0000);
                saw_keyup_lp = true;
            }
            if m.message == WM_CHAR {
                if m.w_param == 0x01 {
                    saw_ctrl_a_char = true;
                } else if m.w_param == u64::from(b'a') {
                    saw_plain_a = true;
                }
            }
        }
        assert!(saw_keydown_lp && saw_keyup_lp && saw_ctrl_a_char && !saw_plain_a);

        // AltGr (Ctrl + Alt bersama) tidak boleh menelan '@'.
        let mut state_altgr = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_altgr,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    ctrl: true,
                    alt: true,
                    ..ModifierFlags::default()
                },
            },
        );
        apply_wayland_event_to_state(
            &mut state_altgr,
            0x10010,
            WaylandInputEvent::Key {
                key: 3,
                pressed: true,
                time_ms: 20,
                key_text: XkbKeyText::Char(u32::from(b'@')),
            },
        );
        let mut saw_altgr_at = false;
        while let Some(m) = state_altgr.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_CHAR && m.w_param == u64::from(b'@') {
                saw_altgr_at = true;
            }
        }
        assert!(saw_altgr_at, "AltGr '@' must not be swallowed");

        // Alt saja (tanpa Ctrl) tidak mengirim WM_CHAR('a').
        let mut state_alt = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_alt,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    alt: true,
                    ..ModifierFlags::default()
                },
            },
        );
        apply_wayland_event_to_state(
            &mut state_alt,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 30,
                key_text: XkbKeyText::Char(u32::from(b'a')),
            },
        );
        while let Some(m) = state_alt.msg_queue.peek(0, 0, 0, 1) {
            assert_ne!(m.message, WM_CHAR, "Alt-only must not emit WM_CHAR");
        }
    }

    #[test]
    fn user32_map_virtual_key_to_unicode_and_keyboard_layout_work() {
        assert_eq!(map_virtual_key(0x41, 0), 0x1E);
        assert_eq!(map_virtual_key(0x1E, 1), 0x41);
        assert_eq!(map_virtual_key(0xBE, 2), u32::from(b'.'));
        assert_eq!(map_virtual_key(0xBC, 2), u32::from(b','));

        let mut ks = [0u8; 256];
        ks[0x10] = 0x80; // Shift
        let mut out = [0u16; 4];
        assert_eq!(
            translate_vk_to_unicode(u32::from(b'2'), ks.as_ptr(), out.as_mut_ptr(), 4),
            1
        );
        assert_eq!(out[0], u16::from(b'@'));

        let mut ks_ctrl = [0u8; 256];
        ks_ctrl[0x11] = 0x80; // Ctrl
        assert_eq!(
            translate_vk_to_unicode(0x41, ks_ctrl.as_ptr(), out.as_mut_ptr(), 4),
            1
        );
        assert_eq!(out[0], 0x0001);

        // Buffer null atau kapasitas 0 harus aman mengembalikan 0.
        assert_eq!(translate_vk_to_unicode(0x41, ks.as_ptr(), core::ptr::null_mut(), 4), 0);
        assert_eq!(translate_vk_to_unicode(0x41, ks.as_ptr(), out.as_mut_ptr(), 0), 0);

        let hkl_addr = match crate::user32_wave5b::resolve_user32_wave5b_symbol("GetKeyboardLayout") {
            Some(a) => a,
            None => panic!("GetKeyboardLayout must resolve"),
        };
        let get_kl: extern "win64" fn(u32) -> u64 =
            // SAFETY: Alamat berasal dari tabel handler `user32_wave5b` ber-ABI `extern "win64"`.
            unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(hkl_addr)) };
        assert_eq!(get_kl(0), 0x0409_0409);
    }

    #[test]
    fn user32_keyboard_review_fixes_sync_modifiers_xkb_nochar_azerty_numpad_and_wparam() {
        // Critical #1: sync_modifiers_to_state(ctrl=false) wajib melepas VK_LCONTROL & VK_RCONTROL.
        let mut state = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 29,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        assert_eq!(state.kbd_bytes[0xA2], 0x80);
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags::default(),
            },
        );
        assert_eq!(state.kbd_bytes[0xA2], 0);
        assert_eq!(state.kbd_bytes[0xA3], 0);
        assert_eq!(state.kbd_bytes[0x11], 0);
        assert_eq!(key_state_from_byte(state.kbd_bytes[0xA2]), 0);

        // Important #6: WM_KEYDOWN untuk LCtrl wajib memakai VK_CONTROL (0x11) di w_param.
        let Some(ctrl_down) = state.msg_queue.peek(0, 0, 0, 1) else {
            panic!("expected WM_KEYDOWN for LCtrl");
        };
        assert_eq!(ctrl_down.message, WM_KEYDOWN);
        assert_eq!(ctrl_down.w_param, 0x11);

        // Important #1: GetKeyState & GetKeyboardState selalu konsisten untuk CapsLock toggle.
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    caps_lock: true,
                    ..ModifierFlags::default()
                },
            },
        );
        assert_eq!(state.kbd_bytes[0x14] & 0x01, 0x01);
        assert_eq!(key_state_from_byte(state.kbd_bytes[0x14]) & 0x0001, 0x0001);

        // Important #2: XkbKeyText::NoChar (mis. dead key) tidak boleh fallback ke US QWERTY.
        assert_eq!(
            resolve_wm_char(b'A', 30, XkbKeyText::NoChar, ModifierFlags::default()),
            None
        );

        // Important #3: Ctrl+A pada AZERTY (evdev 16 = 'Q' fisik, XKB kirim Char(0x01)) -> 0x01.
        assert_eq!(
            resolve_wm_char(
                b'Q',
                16,
                XkbKeyText::Char(0x01),
                ModifierFlags {
                    ctrl: true,
                    ..ModifierFlags::default()
                }
            ),
            Some(0x01)
        );

        // Important #4: Numpad Shift membalik NumLock (`num_lock ^ shift`).
        let np7 = KEY_MAPPINGS.iter().find(|e| e.evdev == 71);
        let Some(np7_entry) = np7 else {
            panic!("missing numpad 7 entry");
        };
        assert_eq!(us_qwerty_char_for_entry(np7_entry, false, false, true), Some(u32::from(b'7')));
        assert_eq!(us_qwerty_char_for_entry(np7_entry, true, false, true), None);
        assert_eq!(us_qwerty_char_for_entry(np7_entry, true, false, false), Some(u32::from(b'7')));
    }

    #[test]
    fn user32_create_window_ex_w_dispatches_wm_nccreate_before_wm_create() {
        static MSGS: std::sync::Mutex<Vec<(u32, u64)>> = std::sync::Mutex::new(Vec::new());
        extern "win64" fn capture_wndproc(_hwnd: u64, msg: u32, _wp: u64, lp: i64) -> i64 {
            let param = if (msg == 0x0081 || msg == 0x0001) && lp != 0 {
                // SAFETY: `lp` menunjuk `CREATESTRUCTW` sementara selama `CreateWindowExW`.
                unsafe {
                    (*core::ptr::with_exposed_provenance::<CreateStructWLayout>(
                        usize::try_from(u64::from_ne_bytes(lp.to_ne_bytes())).unwrap_or(0),
                    ))
                    .lp_create_params
                }
            } else {
                0
            };
            MSGS.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((msg, param));
            if msg == 0x0081 { 1 } else { 0 }
        }
        MSGS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let cls_name: Vec<u16> = "WaveCNcCreateCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((capture_wndproc as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x1_4000_0000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);
        let hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0,
            0,
            0,
            1,
            1,
            HWND_MESSAGE,
            0,
            0x1_4000_0000,
            core::ptr::with_exposed_provenance_mut(0xCAFE_BABEu64 as usize),
        );
        assert_ne!(hwnd, 0);
        let msgs = MSGS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(msgs, vec![(0x0081, 0xCAFE_BABE), (0x0001, 0xCAFE_BABE)]);
        assert_eq!(user32_def_window_proc_w(hwnd, 0x0081, 0, 0), 1);
        let _ = user32_destroy_window(hwnd);
    }

    #[test]
    fn user32_get_dc_and_window_from_dc_track_hwnd_and_desktop() {
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.active_hwnd = 0;
        }
        let hdc_desktop = user32_get_dc(0);
        assert_ne!(hdc_desktop, 0);
        assert_eq!(
            user32_window_from_dc(hdc_desktop),
            user32_get_desktop_window()
        );

        let custom_hwnd = 0x0010_ABCD;
        let hdc_win = user32_get_dc(custom_hwnd);
        assert_ne!(hdc_win, 0);
        assert_ne!(hdc_win, hdc_desktop);
        assert_eq!(user32_window_from_dc(hdc_win), custom_hwnd);
        assert_eq!(user32_window_from_dc(0), 0);

        assert_eq!(user32_release_dc(custom_hwnd, hdc_win), 1);
        assert_eq!(user32_window_from_dc(hdc_win), 0);
        assert_eq!(
            user32_window_from_dc(hdc_desktop),
            user32_get_desktop_window()
        );
        assert_eq!(user32_release_dc(0, hdc_desktop), 1);
        assert_eq!(user32_window_from_dc(hdc_desktop), 0);
    }

    #[test]
    fn user32_message_queues_are_isolated_per_thread() {
        let cls_name: Vec<u16> = "WaveCPerThreadMsgCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((user32_def_window_proc_w as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x1_4000_0000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);

        let tid_a = linux_host::platform::syscall::sys_gettid();
        let hwnd_a = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0,
            0,
            0,
            1,
            1,
            HWND_MESSAGE,
            0,
            0x1_4000_0000,
            core::ptr::null_mut(),
        );
        assert_ne!(hwnd_a, 0);
        assert_eq!(
            user32_get_window_thread_process_id(hwnd_a, core::ptr::null_mut()),
            tid_a
        );

        let cls_clone = cls_name.clone();
        let (tx_b_ready, rx_b_ready) = std::sync::mpsc::channel::<(u32, u64)>();
        let (tx_a_done, rx_a_done) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let tid_b = linux_host::platform::syscall::sys_gettid();
            let hwnd_b = user32_create_window_ex_w(
                0,
                cls_clone.as_ptr(),
                core::ptr::null(),
                0,
                0,
                0,
                1,
                1,
                HWND_MESSAGE,
                0,
                0x1_4000_0000,
                core::ptr::null_mut(),
            );
            assert_ne!(hwnd_b, 0);
            assert_eq!(
                user32_get_window_thread_process_id(hwnd_a, core::ptr::null_mut()),
                tid_a
            );
            assert_eq!(
                user32_get_window_thread_process_id(hwnd_b, core::ptr::null_mut()),
                tid_b
            );
            // Thread B mem-post pesan ke jendela milik Thread A: Thread B TIDAK boleh mencurinya.
            assert_eq!(user32_post_message_w(hwnd_a, 0x0410, 0xAA, 0), 1);
            let mut stolen = MsgLayout::default();
            assert_eq!(
                user32_peek_message_a(&mut stolen, 0, 0, 0, 1),
                0,
                "thread B must not steal message posted to thread A's HWND"
            );
            assert_eq!(user32_get_queue_status(0xFFFF), 0);
            if tx_b_ready.send((tid_b, hwnd_b)).is_err() {
                panic!("send tid_b failed");
            }
            if rx_a_done.recv().is_err() {
                panic!("wait thread A failed");
            }
            let mut got = MsgLayout::default();
            assert_eq!(user32_peek_message_a(&mut got, 0, 0, 0, 1), 1);
            assert_eq!(got.hwnd, 0);
            assert_eq!(got.message, 0x0411);
            assert_eq!(got.w_param, 0xBB);
            let _ = user32_destroy_window(hwnd_b);
        });

        let Ok((tid_b, _hwnd_b)) = rx_b_ready.recv() else {
            panic!("recv tid_b failed");
        };
        assert_ne!(tid_a, tid_b);
        // Thread A menerima pesan miliknya sendiri dari Thread B.
        let mut msg_a = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut msg_a, 0, 0, 0, 1), 1);
        assert_eq!(msg_a.hwnd, hwnd_a);
        assert_eq!(msg_a.message, 0x0410);
        assert_eq!(msg_a.w_param, 0xAA);

        // Thread A mengirim PostThreadMessageW ke Thread B; Thread A tidak boleh mencurinya.
        let Some(ptm_sym) = resolve_user32_symbol(SymbolLookup::Name("PostThreadMessageW")) else {
            panic!("PostThreadMessageW must resolve");
        };
        let ptm_addr = ptm_sym.as_u64();
        // SAFETY: `ptm_addr` adalah pointer fungsi `extern "win64" fn(u32, u32, u64, i64) -> i32`.
        let post_thread_msg: extern "win64" fn(u32, u32, u64, i64) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ptm_addr).unwrap_or(0),
            ))
        };
        assert_eq!(post_thread_msg(tid_b, 0x0411, 0xBB, 0), 1);
        let mut not_mine = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut not_mine, 0, 0, 0, 1), 0);
        if tx_a_done.send(()).is_err() {
            panic!("signal thread B failed");
        }
        if worker.join().is_err() {
            panic!("join thread B failed");
        }
        let _ = user32_destroy_window(hwnd_a);
    }

    #[test]
    fn user32_set_timer_delivers_wm_timer_and_kill_timer_stops_it() {
        let handle = std::thread::spawn(|| {
            const HWND_MESSAGE: u64 = 0xFFFF_FFFF_FFFF_FFFD;
            const WM_TIMER_ID: u32 = 0x0113;

            let class_name: Vec<u16> = "WaveCTimerMsgPumpClass\0".encode_utf16().collect();
            let wc = WndClassExWLayout {
                cb_size: 80,
                style: 0,
                wnd_proc: u64::try_from((user32_def_window_proc_w as *const ()).addr()).unwrap_or(0),
                cls_extra: 0,
                wnd_extra: 0,
                instance: 0x1_4000_0000,
                icon: 0,
                cursor: 0,
                background: 0,
                menu_name: core::ptr::null(),
                class_name: class_name.as_ptr(),
                icon_sm: 0,
            };
            assert_ne!(user32_register_class_ex_w(&wc), 0);
            let hwnd = user32_create_window_ex_w(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                1,
                1,
                HWND_MESSAGE,
                0,
                0x1_4000_0000,
                core::ptr::null_mut(),
            );
            assert_ne!(hwnd, 0);

            let Some(set_sym) = resolve_user32_symbol(SymbolLookup::Name("SetTimer")) else {
                panic!("SetTimer must resolve");
            };
            let set_addr = set_sym.as_u64();
            let Some(kill_sym) = resolve_user32_symbol(SymbolLookup::Name("KillTimer")) else {
                panic!("KillTimer must resolve");
            };
            let kill_addr = kill_sym.as_u64();
            // SAFETY: `set_addr` dan `kill_addr` adalah pointer fungsi `extern "win64"` dari resolver user32.
            let set_timer: extern "win64" fn(u64, u64, u32, u64) -> u64 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(set_addr).unwrap_or(0),
                ))
            };
            // SAFETY: `kill_addr` adalah pointer fungsi `extern "win64"` dari resolver user32.
            let kill_timer: extern "win64" fn(u64, u64) -> i32 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(kill_addr).unwrap_or(0),
                ))
            };

            assert_eq!(set_timer(hwnd, 42, 15, 0), 42);
            // Tunggu lewat MsgWaitForMultipleObjectsEx sampai WM_TIMER terpicu.
            let wait_rc =
                user32_msg_wait_for_multiple_objects_ex(0, core::ptr::null(), 100, 0xFFFF, 0);
            assert_eq!(
                wait_rc, 0,
                "MsgWaitForMultipleObjectsEx must wake with WAIT_OBJECT_0 when SetTimer expires"
            );
            let mut msg = MsgLayout::default();
            assert_eq!(user32_peek_message_a(&mut msg, 0, 0, 0, 1), 1);
            assert_eq!(msg.hwnd, hwnd);
            assert_eq!(msg.message, WM_TIMER_ID);
            assert_eq!(msg.w_param, 42);

            // KillTimer menghentikan timer sehingga tidak ada WM_TIMER lagi.
            assert_eq!(kill_timer(hwnd, 42), 1);
            assert_eq!(kill_timer(hwnd, 42), 0);
            std::thread::sleep(std::time::Duration::from_millis(30));
            let mut after_kill = MsgLayout::default();
            assert_eq!(user32_peek_message_a(&mut after_kill, 0, 0, 0, 1), 0);
            let _ = user32_destroy_window(hwnd);
        });
        if handle.join().is_err() {
            panic!("timer test thread panicked");
        }
    }

    #[test]
    fn user32_set_active_window_updates_active_hwnd_and_returns_previous() {
        let Some(va) = resolve_user32_symbol(SymbolLookup::Name("SetActiveWindow")) else {
            panic!("user32.dll!SetActiveWindow must resolve");
        };
        let ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(va.as_u64()).unwrap_or(0),
        );
        // SAFETY: `va` berasal dari resolver `user32.dll!SetActiveWindow` ber-ABI `extern "win64"`.
        let set_active: extern "win64" fn(u64) -> u64 = unsafe { core::mem::transmute(ptr) };

        let _prev0 = set_active(0x10010);
        assert_eq!(user32_get_active_window(), 0x10010);
        let prev1 = set_active(0x10020);
        assert_eq!(prev1, 0x10010);
        assert_eq!(user32_get_active_window(), 0x10020);
        let _ = set_active(0);
    }

    #[test]
    fn user32_focus_lost_synthesizes_keyup_for_held_modifiers_and_focus_gained_restores() {
        let mut state = User32State::new_for_test();
        let cls: smallvec::SmallVec<[u16; 64]> =
            "FocusKeyClass".encode_utf16().collect();
        let _ = state.registry.register_class(WindowClassRecord {
            class_name: cls.clone(),
            window_proc: 0,
            instance: 0,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        });
        let r = RectLayout { left: 0, top: 0, right: 640, bottom: 480 };
        let Some(hwnd) = state.registry.create_window(&cls, &cls, 0, 0, r, r, 0, 0).map(|h| h.0)
        else {
            panic!("failed to create test window");
        };
        state.active_hwnd = hwnd;
        state.focus_hwnd = hwnd;
        state.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 320,
            top: 240,
            right: 320,
            bottom: 240,
        }));
        state.locked_hwnd = hwnd;

        // Tekan Alt (56), Ctrl (29), dan 'a' (30).
        apply_wayland_event_to_state(
            &mut state,
            hwnd,
            WaylandInputEvent::Key {
                key: 56,
                pressed: true,
                time_ms: 10,
                key_text: XkbKeyText::NoChar,
            },
        );
        apply_wayland_event_to_state(
            &mut state,
            hwnd,
            WaylandInputEvent::Key {
                key: 29,
                pressed: true,
                time_ms: 11,
                key_text: XkbKeyText::NoChar,
            },
        );
        apply_wayland_event_to_state(
            &mut state,
            hwnd,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 12,
                key_text: XkbKeyText::NoChar,
            },
        );
        while state.msg_queue.peek(0, 0, 0, 1).is_some() {}

        // Sesuai desain §6.1.1: PointerLeave tidak menghapus lock/clip maupun status tombol keyboard.
        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::PointerLeave);
        assert!(matches!(
            state.hub.pointer_fsm.mode(),
            PointerConstraintMode::Locked(_)
        ));
        assert!(state.modifiers.alt && state.modifiers.ctrl);

        // FocusLost (on_kbd_leave) WAJIB menyintesis WM_KEYUP untuk VK_MENU, VK_CONTROL, dan 'A'
        // agar ZFGameBrowser tidak pernah menyimpan modifier macet setelah Alt+Tab.
        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::FocusLost);
        let mut keyups = Vec::new();
        let mut saw_killfocus = false;
        while let Some(m) = state.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_KEYUP {
                keyups.push(m.w_param);
            }
            if m.message == WM_KILLFOCUS {
                saw_killfocus = true;
            }
        }
        assert!(
            keyups.contains(&0x12),
            "FocusLost must synthesize WM_KEYUP for held VK_MENU (0x12): {keyups:?}"
        );
        assert!(
            keyups.contains(&0x11),
            "FocusLost must synthesize WM_KEYUP for held VK_CONTROL (0x11): {keyups:?}"
        );
        assert!(
            keyups.contains(&u64::from(b'A')),
            "FocusLost must synthesize WM_KEYUP for held 'A': {keyups:?}"
        );
        assert!(saw_killfocus, "FocusLost must send WM_KILLFOCUS (0x0008)");
        assert!(!state.modifiers.alt && !state.modifiers.ctrl);
        assert_eq!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Free);

        // FocusGained (on_kbd_enter) memulihkan WM_ACTIVATEAPP/WM_ACTIVATE/WM_SETFOCUS.
        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::FocusGained);
        let mut saw_setfocus = false;
        while let Some(m) = state.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_SETFOCUS {
                saw_setfocus = true;
            }
        }
        assert!(saw_setfocus, "FocusGained must send WM_SETFOCUS");
    }

    #[test]
    fn user32_clipboard_roundtrip_unicode_ansi_and_cross_process_ipc_file() {
        let Some(open_va) = resolve_user32_symbol(SymbolLookup::Name("OpenClipboard")) else {
            panic!("OpenClipboard must resolve");
        };
        let Some(close_va) = resolve_user32_symbol(SymbolLookup::Name("CloseClipboard")) else {
            panic!("CloseClipboard must resolve");
        };
        let Some(empty_va) = resolve_user32_symbol(SymbolLookup::Name("EmptyClipboard")) else {
            panic!("EmptyClipboard must resolve");
        };
        let Some(avail_va) = resolve_user32_symbol(SymbolLookup::Name("IsClipboardFormatAvailable"))
        else {
            panic!("IsClipboardFormatAvailable must resolve");
        };
        let Some(get_va) = resolve_user32_symbol(SymbolLookup::Name("GetClipboardData")) else {
            panic!("GetClipboardData must resolve");
        };
        let Some(set_va) = resolve_user32_symbol(SymbolLookup::Name("SetClipboardData")) else {
            panic!("SetClipboardData must resolve");
        };
        let Some(seq_va) = resolve_user32_symbol(SymbolLookup::Name("GetClipboardSequenceNumber"))
        else {
            panic!("GetClipboardSequenceNumber must resolve");
        };
        // SAFETY: Seluruh alamat berasal dari resolver `user32.dll` ber-ABI `extern "win64"`.
        let (open_cb, close_cb, empty_cb, is_avail, get_cb, set_cb, get_seq) = unsafe {
            (
                core::mem::transmute::<*const (), extern "win64" fn(u64) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(open_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(close_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(empty_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u32) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(avail_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u32) -> u64>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(get_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u32, u64) -> u64>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(set_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> u32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(seq_va.as_u64()).unwrap_or(0),
                    ),
                ),
            )
        };

        let tmp_ipc = std::env::temp_dir().join(format!(
            "win64_cb_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_ipc);
        assert!(std::fs::create_dir_all(&tmp_ipc).is_ok());
        let prev_ipc = linux_host::ipc::namespace::active_ipc_root();
        linux_host::ipc::namespace::set_active_ipc_root(tmp_ipc.to_string_lossy().as_bytes());

        assert_eq!(open_cb(0), 1, "OpenClipboard must succeed");
        assert_eq!(empty_cb(), 1);
        assert_eq!(is_avail(13), 0);
        assert_eq!(close_cb(), 1);

        // Simulasi proses induk Wayland menulis teks clipboard ke namespace IPC bersama.
        assert!(std::fs::write(tmp_ipc.join("clipboard.utf8"), "482910").is_ok());
        assert!(get_seq() > 0, "GetClipboardSequenceNumber must be non-zero after update");
        assert_eq!(is_avail(13), 1, "CF_UNICODETEXT must be available");
        assert_eq!(is_avail(1), 1, "CF_TEXT must be available");
        assert_eq!(open_cb(0), 1);
        let h_uni = get_cb(13);
        assert_ne!(h_uni, 0, "GetClipboardData(CF_UNICODETEXT) must return non-null buffer");
        let uni_ptr =
            core::ptr::with_exposed_provenance::<u16>(usize::try_from(h_uni).unwrap_or(0));
        let got_uni = read_wide_cstr(uni_ptr, 64);
        assert_eq!(String::from_utf16_lossy(&got_uni), "482910");

        let h_ansi = get_cb(1);
        assert_ne!(h_ansi, 0);
        let ansi_ptr =
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(h_ansi).unwrap_or(0));
        assert_eq!(read_ansi_lossy(ansi_ptr, 64), "482910");

        // SetClipboardData(CF_UNICODETEXT) memperbarui clipboard + file IPC.
        let mut new_w = windows_runtime::utf8_to_utf16le("991234");
        new_w.push(0);
        let new_ptr = u64::try_from(new_w.as_ptr().addr()).unwrap_or(0);
        assert_eq!(empty_cb(), 1);
        assert_eq!(set_cb(13, new_ptr), new_ptr);
        assert_eq!(close_cb(), 1);
        assert_eq!(
            std::fs::read_to_string(tmp_ipc.join("clipboard.utf8")).ok().as_deref(),
            Some("991234")
        );

        // Error/boundary: format tak didukung -> 0, EmptyClipboard mengosongkan.
        assert_eq!(is_avail(9999), 0);
        assert_eq!(open_cb(0), 1);
        assert_eq!(get_cb(9999), 0);
        assert_eq!(empty_cb(), 1);
        assert_eq!(close_cb(), 1);
        assert_eq!(is_avail(13), 0);

        linux_host::ipc::namespace::set_active_ipc_root(&prev_ipc);
        let _ = std::fs::remove_dir_all(&tmp_ipc);
    }

    #[test]
    fn user32_cursor_visibility_tracks_win32_zero_base_show_set_and_clip() {
        let mut st = User32State::new_empty();
        // Semantik Win32: counter awal = 0 (terlihat); satu ShowCursor(FALSE) -> -1 (tersembunyi).
        assert_eq!(st.hub.pointer_fsm.cursor_display_count(), 0);
        assert!(!should_hide_wayland_cursor(&st));

        assert_eq!(st.hub.pointer_fsm.show_cursor(false), -1);
        assert!(should_hide_wayland_cursor(&st));

        assert_eq!(st.hub.pointer_fsm.show_cursor(true), 0);
        st.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 100,
            top: 100,
            right: 100,
            bottom: 100,
        }));
        assert!(should_hide_wayland_cursor(&st));

        st.hub.pointer_fsm.set_clip_cursor(None);
        let _ = st.hub.pointer_fsm.set_cursor(0);
        assert!(should_hide_wayland_cursor(&st));

        let _ = st.hub.pointer_fsm.set_cursor(DEFAULT_CURSOR_HANDLE);
        assert!(!should_hide_wayland_cursor(&st));

        // LoadCursorA harus mengembalikan handle non-nol (sama seperti LoadCursorW).
        let load_a = resolve_user32_symbol(SymbolLookup::Name("LoadCursorA"));
        assert!(load_a.is_some());
        assert_ne!(user32_load_cursor_w(0, 32512), 0);

        // SetCursor(0) mengembalikan handle sebelumnya dan menyembunyikan kursor.
        let prev = user32_set_cursor(0);
        assert_ne!(prev, 0);
        assert_eq!(user32_get_cursor(), 0);
        assert_eq!(user32_set_cursor(DEFAULT_CURSOR_HANDLE), 0);
        assert_eq!(user32_get_cursor(), DEFAULT_CURSOR_HANDLE);

        // CreateIconIndirect dengan ICONINFO valid mengembalikan handle non-nol dan tetap valid setelah DeleteObject.
        let px_2x2 = [255u8; 2 * 2 * 4];
        let hbm = crate::win32::gdi32::bitmap_dib::create_bitmap(2, -2, 1, 32, px_2x2.as_ptr());
        let icon_info = windows_runtime::input::cursor_bitmap::IconInfoLayout {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            pad0: 0,
            hbm_mask: 0,
            hbm_color: hbm,
        };
        let icon = user32_create_icon_indirect(core::ptr::from_ref(&icon_info).cast::<u8>());
        assert_ne!(icon, 0);
        let _ = crate::win32::gdi32::bitmap_dib::delete_object(hbm);
        assert_eq!(user32_destroy_icon(icon), 1);

        // Akumulasi fraksi RelativeMotion meneruskan gerak halus tanpa dibulatkan habis ke 0.
        st.hub.mouse_reg.apply_flags(0);
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::RelativeMotion {
                dx_unaccel: 0.6,
                dy_unaccel: -0.6,
                time_ms: 10,
            },
        );
        assert!(st.hub.raw_input_store.is_empty());
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::RelativeMotion {
                dx_unaccel: 0.6,
                dy_unaccel: -0.6,
                time_ms: 11,
            },
        );
        let ev = st.hub.raw_input_store.back().map(|(_, _, p)| match *p {
            RawInputPacket::Mouse(m) => (m.dx, m.dy),
            _ => (0, 0),
        });
        assert_eq!(ev, Some((1, -1)));
    }

    #[test]
    fn user32_raw_input_buffer_and_mouse_wheel_deliver_motion_wheel_and_lparam() {
        let mut st = User32State::new_empty();
        st.cursor_pos = PointLayout { x: 640, y: 360 };
        st.hub.mouse_reg.apply_flags(0);
        st.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 640,
            top: 360,
            right: 640,
            bottom: 360,
        }));

        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::RelativeMotion {
                dx_unaccel: 14.0,
                dy_unaccel: -9.0,
                time_ms: 100,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerAxis {
                vertical_delta_120: -120,
                horizontal_delta_120: 0,
                time_ms: 101,
            },
        );

        // WM_MOUSEWHEEL wajib membawa lParam = MAKELPARAM(cursor_pos.x, cursor_pos.y), bukan 0.
        let mut saw_wheel_msg = false;
        while let Some(msg) = st.msg_queue.peek(0, 0, 0, 1) {
            if msg.message == WM_MOUSEWHEEL {
                saw_wheel_msg = true;
                assert_eq!(msg.l_param, pack_point_lparam(PointLayout { x: 640, y: 360 }));
                let delta = ((msg.w_param >> 16) as u16) as i16;
                assert_eq!(delta, -120);
            }
        }
        assert!(saw_wheel_msg, "PointerAxis harus mengirim WM_MOUSEWHEEL");

        // Pindahkan state ke global untuk uji ABI user32_get_raw_input_buffer.
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.raw_buffer_queue.clear();
            g.cursor_pos = PointLayout { x: 640, y: 360 };
            g.hub.mouse_reg.apply_flags(0);
            g.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
                left: 640,
                top: 360,
                right: 640,
                bottom: 360,
            }));
            apply_wayland_event_to_state(
                &mut g,
                1,
                WaylandInputEvent::RelativeMotion {
                    dx_unaccel: 14.0,
                    dy_unaccel: -9.0,
                    time_ms: 100,
                },
            );
            apply_wayland_event_to_state(
                &mut g,
                1,
                WaylandInputEvent::PointerAxis {
                    vertical_delta_120: -120,
                    horizontal_delta_120: 0,
                    time_ms: 101,
                },
            );
        }

        let mut req_sz = 0u32;
        assert_eq!(user32_get_raw_input_buffer(core::ptr::null_mut(), &mut req_sz, 24), 0);
        assert_eq!(req_sz, 48);

        let mut small_sz = 16u32;
        let mut small_buf = [0u8; 16];
        assert_eq!(
            user32_get_raw_input_buffer(small_buf.as_mut_ptr(), &mut small_sz, 24),
            u32::MAX
        );
        assert_eq!(small_sz, 48);

        let mut buf = [RawInputMouseLayout::default(); 4];
        let mut cap = u32::try_from(core::mem::size_of_val(&buf)).unwrap_or(0);
        let count = user32_get_raw_input_buffer(buf.as_mut_ptr().cast::<u8>(), &mut cap, 24);
        assert_eq!(count, 2);
        assert_eq!(buf[0].header.dw_type, RIM_TYPEMOUSE);
        assert_eq!(buf[0].header.dw_size, 48);
        assert_eq!(buf[0].mouse.us_flags, MOUSE_MOVE_RELATIVE);
        assert_eq!(buf[0].mouse.l_last_x, 14);
        assert_eq!(buf[0].mouse.l_last_y, -9);
        assert_eq!(buf[1].header.dw_type, RIM_TYPEMOUSE);
        assert_eq!(buf[1].header.dw_size, 48);
        assert_eq!(buf[1].mouse.us_button_flags, 0x0400);
        assert_eq!(buf[1].mouse.us_button_data as i16, -120);

        // Antrean sudah terkuras -> panggilan berikutnya kembali 0.
        let mut cap2 = u32::try_from(core::mem::size_of_val(&buf)).unwrap_or(0);
        assert_eq!(user32_get_raw_input_buffer(buf.as_mut_ptr().cast::<u8>(), &mut cap2, 24), 0);
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            while g.msg_queue.peek(1, 0, 0, 1).is_some() {}
            g.hub.pointer_fsm.set_clip_cursor(None);
            g.hub.mouse_reg.apply_flags(windows_runtime::input::input_fabric::RawInputRegFlags::RIDEV_REMOVE);
        }
    }

    #[test]
    fn user32_drag_and_multi_handler_raw_input_preserve_mk_lbutton_capture_and_hraw() {
        // GetCapture wajib mengembalikan hwnd yang diset oleh SetCapture, bukan stub 0.
        let get_cap_addr = resolve_user32_symbol(SymbolLookup::Name("GetCapture"));
        assert!(get_cap_addr.is_some());
        let get_cap_raw = get_cap_addr.map_or(0usize, |va| usize::try_from(va.as_u64()).unwrap_or(0));
        // SAFETY: Alamat `GetCapture` memiliki ABI `extern "win64" fn() -> u64`.
        let get_capture: extern "win64" fn() -> u64 =
            unsafe { core::mem::transmute::<usize, extern "win64" fn() -> u64>(get_cap_raw) };
        let prev = user32_set_capture(0x55AA);
        assert_eq!(get_capture(), 0x55AA);
        assert_eq!(user32_release_capture(), 1);
        assert_eq!(get_capture(), 0);
        let _ = prev;

        // Tahan klik kiri + geser -> WM_MOUSEMOVE wajib menyertakan MK_LBUTTON (0x0001),
        // dan dua panggilan GetRawInputData pada HRAWINPUT (lParam) yang sama harus sama-sama sukses.
        let mut st = User32State::new_empty();
        st.hub.mouse_reg.apply_flags(0);
        st.has_cursor_pos = false;
        st.cursor_pos = PointLayout { x: 0, y: 0 };

        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerMotion {
                x: 100.0,
                y: 200.0,
                time_ms: 10,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 11,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerMotion {
                x: 140.0,
                y: 230.0,
                time_ms: 12,
            },
        );

        let mut saw_drag_move = false;
        let mut last_raw_handle = 0u64;
        while let Some(msg) = st.msg_queue.peek(0, 0, 0, 1) {
            if msg.message == WM_MOUSEMOVE && msg.time == 12 {
                saw_drag_move = true;
                assert_ne!(
                    msg.w_param & 0x0001,
                    0,
                    "WM_MOUSEMOVE saat drag wajib menyertakan MK_LBUTTON"
                );
            }
            if msg.message == WM_INPUT && msg.time == 12 {
                last_raw_handle = u64::from_ne_bytes(msg.l_param.to_ne_bytes());
            }
        }
        assert!(saw_drag_move);
        assert_ne!(last_raw_handle, 0);
        let drag_pkt = st
            .hub
            .raw_input_store
            .iter()
            .rev()
            .find_map(|&(h, _, p)| if h == last_raw_handle { Some(p) } else { None });
        let Some(drag_pkt) = drag_pkt else {
            panic!("HRAWINPUT untuk drag tidak tersimpan di raw_input_store");
        };

        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: false,
                time_ms: 13,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerMotion {
                x: 150.0,
                y: 235.0,
                time_ms: 14,
            },
        );
        let mut saw_post_release_move = false;
        while let Some(msg) = st.msg_queue.peek(0, 0, 0, 1) {
            if msg.message == WM_MOUSEMOVE && msg.time == 14 {
                saw_post_release_move = true;
                assert_eq!(msg.w_param & 0x0001, 0);
            }
        }
        assert!(saw_post_release_move);

        let hraw_drag = 0x7777_0001u64;
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.raw_input_store.push_back((hraw_drag, 0, drag_pkt));
        }

        // Dua pembacaan berurutan GetRawInputData pada hRawInput yang sama (seperti 2 WndProc Unity) harus sama-sama sukses.
        for _ in 0..2 {
            let mut raw = RawInputMouseLayout::default();
            let mut sz = u32::try_from(core::mem::size_of::<RawInputMouseLayout>()).unwrap_or(0);
            let rc = user32_get_raw_input_data(
                hraw_drag,
                RID_INPUT,
                (&mut raw as *mut RawInputMouseLayout).cast::<u8>(),
                &mut sz,
                24,
            );
            assert_eq!(rc, 48);
            assert_eq!(raw.mouse.l_last_x, 40);
            assert_eq!(raw.mouse.l_last_y, 30);
        }
    }

    #[test]
    fn user32_surface_leave_preserves_capture_and_clip_while_focus_lost_clears() {
        let mut st = User32State::new_empty();
        let full = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        st.capture_hwnd = 0x1001;
        st.hub.pointer_fsm.set_clip_cursor(Some(full));
        apply_wayland_event_to_state(
            &mut st,
            0x1001,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 10,
            },
        );
        while st.msg_queue.peek(0, 0, 0, 1).is_some() {}

        // PointerLeave transien tidak boleh menghapus capture_hwnd atau clip_rect.
        apply_wayland_event_to_state(&mut st, 0x1001, WaylandInputEvent::PointerLeave);
        assert_eq!(st.capture_hwnd, 0x1001);
        assert_eq!(
            st.hub.pointer_fsm.mode(),
            PointerConstraintMode::Confined(full)
        );

        // FocusLost wajib menghapus capture, melepas clip, dan menyintesis WM_LBUTTONUP.
        apply_wayland_event_to_state(&mut st, 0x1001, WaylandInputEvent::FocusLost);
        assert_eq!(st.capture_hwnd, 0);
        assert_eq!(st.hub.pointer_fsm.mode(), PointerConstraintMode::Free);
        let mut saw_lbtn_up = false;
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_LBUTTONUP {
                saw_lbtn_up = true;
            }
        }
        assert!(saw_lbtn_up, "FocusLost harus menyintesis WM_LBUTTONUP bila klik kiri tertahan");
    }

    #[test]
    fn user32_confined_clip_cursor_allows_drag_motion_and_get_clip_cursor_returns_rect() {
        let full = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        assert_eq!(user32_clip_cursor(&full), 1);
        let mut out = RectLayout::default();
        assert_eq!(user32_get_clip_cursor(&mut out), 1);
        assert_eq!(out, full);
        assert_eq!(user32_clip_cursor(core::ptr::null()), 1);

        // Drag pada mode Confined: 3 motion berturut-turut ter-coalesce jadi 1 WM_MOUSEMOVE ber-MK_LBUTTON.
        let mut st = User32State::new_empty();
        st.hub.pointer_fsm.set_clip_cursor(Some(full));
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 20,
            },
        );
        for (x, y, t) in [(100.0, 100.0, 21), (120.0, 110.0, 22), (140.0, 130.0, 23)] {
            apply_wayland_event_to_state(&mut st, 1, WaylandInputEvent::PointerMotion { x, y, time_ms: t });
        }
        sync_global_key_bitmap(&st);
        assert!(user32_get_async_key_state(0x01) < 0);
        let mut moves = Vec::new();
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_MOUSEMOVE {
                moves.push((m.pt.x, m.pt.y, m.w_param));
            }
        }
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].0, 140);
        assert_eq!(moves[0].1, 130);
        assert_ne!(moves[0].2 & 0x0001, 0);

        GLOBAL_KEY_BITMAP.clear_non_locks();
    }

    #[test]
    fn user32_horizontal_scroll_emits_wm_mousehwheel_and_ri_mouse_hwheel() {
        let mut st = User32State::new_empty();
        st.cursor_pos = PointLayout { x: 500, y: 300 };
        st.hub.mouse_reg.apply_flags(0);
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerAxis {
                vertical_delta_120: 0,
                horizontal_delta_120: 120,
                time_ms: 50,
            },
        );
        let mut saw_hwheel_msg = false;
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_MOUSEHWHEEL {
                saw_hwheel_msg = true;
                assert_eq!(m.l_param, pack_point_lparam(PointLayout { x: 500, y: 300 }));
                assert_eq!(((m.w_param >> 16) as u16) as i16, 120);
            }
        }
        assert!(saw_hwheel_msg);
        let saw_ri_hwheel = st.hub.raw_input_store.iter().any(|(_, _, pkt)| match *pkt {
            RawInputPacket::Mouse(m) => m.button_flags == RI_MOUSE_HWHEEL && m.button_data == 120,
            _ => false,
        });
        assert!(saw_ri_hwheel);
        assert!(resolve_user32_symbol(SymbolLookup::Name("GetClipCursor")).is_some());
        assert!(resolve_user32_symbol(SymbolLookup::Name("SwapMouseButton")).is_some());
        assert_eq!(user32_swap_mouse_button(1), 0);
        assert_eq!(user32_swap_mouse_button(0), 1);
    }

    #[test]
    fn user32_sync_global_key_bitmap_preserves_held_caps_num_and_scroll_toggle() {
        let mut st = User32State::new_empty();
        // Simulasikan VK_CAPITAL (0x14) sedang ditahan dengan toggle=1, VK_NUMLOCK (0x90)
        // toggle=1, dan VK_SCROLL (0x91) toggle=1 saat GLOBAL_KEY_BITMAP berbeda.
        st.kbd_bytes[0x14] = 0x81;
        st.kbd_bytes[0x90] = 0x81;
        st.kbd_bytes[0x91] = 0x01;
        GLOBAL_KEY_BITMAP.set_vk(0x14, true); // down=1, toggle=1 -> paksa mismatch dengan melepas/ubah
        let mut snap = [0u8; 256];
        GLOBAL_KEY_BITMAP.copy_to_256(&mut snap);
        // Set Caps di state ke 0x80 (down=1, toggle=0) agar berbeda dari bitmap (toggle=1).
        st.kbd_bytes[0x14] = 0x80;
        sync_global_key_bitmap(&st);
        let mut after = [0u8; 256];
        GLOBAL_KEY_BITMAP.copy_to_256(&mut after);
        assert_eq!(after[0x14], 0x80, "VK_CAPITAL yang ditahan tidak boleh lepas/korup");
        assert_eq!(after[0x90], 0x81, "VK_NUMLOCK yang ditahan harus sinkron 0x81");
        assert_eq!(after[0x91], 0x01, "VK_SCROLL toggle bit harus ikut disinkronkan");

        apply_wayland_event_to_state(&mut st, 1, WaylandInputEvent::FocusLost);
        assert_eq!(
            st.kbd_bytes[0x91] & 0x01,
            0x01,
            "FocusLost harus mempertahankan bit toggle VK_SCROLL (0x91)"
        );
        GLOBAL_KEY_BITMAP.clear_non_locks();
    }

    #[test]
    fn user32_drag_detect_waits_past_200ms_until_threshold_crossed() {
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.cursor_pos = PointLayout { x: 100, y: 100 };
            g.kbd_bytes[0x01] = 0x80;
            g.focus_hwnd = 0x2001;
            GLOBAL_KEY_BITMAP.set_vk(0x01, true);
        }
        let mover = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(260));
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.cursor_pos = PointLayout { x: 112, y: 100 };
        });
        let detected = user32_drag_detect(0x2001, PointLayout { x: 100, y: 100 });
        let _ = mover.join();
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.kbd_bytes[0x01] = 0;
            g.focus_hwnd = 0;
            GLOBAL_KEY_BITMAP.set_vk(0x01, false);
        }
        assert_eq!(
            detected, 1,
            "DragDetect wajib menunggu hingga drag >=4px atau tombol dilepas walau >200ms"
        );
    }

    #[test]
    fn user32_raw_input_inputsink_routes_to_target_hwnd_with_rim_inputsink() {
        use crate::backend::input::hub::{RID_HEADER, RIM_INPUTSINK};
        use windows_runtime::RawInputRegFlags;

        let mut st = User32State::new_empty();
        st.focus_hwnd = 0x1001;
        let bg_hwnd = 0x2002u64;
        let devs = [RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 2,
            dw_flags: RawInputRegFlags::RIDEV_INPUTSINK,
            hwnd_target: bg_hwnd,
        }];
        assert_eq!(st.hub.register_raw_devices(&devs), 1);
        apply_wayland_event_to_state(
            &mut st,
            0x1001,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 99,
            },
        );
        let mut wm_input = None;
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_INPUT {
                wm_input = Some(m);
            }
        }
        let Some(msg) = wm_input else {
            panic!("WM_INPUT RIDEV_INPUTSINK tidak dikirim");
        };
        assert_eq!(msg.hwnd, bg_hwnd, "WM_INPUT harus diarahkan ke hwnd_target");
        assert_eq!(msg.w_param, RIM_INPUTSINK, "wParam harus RIM_INPUTSINK (1)");

        let hraw = u64::from_ne_bytes(msg.l_param.to_ne_bytes());
        let mut hdr = RawInputHeaderLayout::default();
        let mut sz = 24u32;
        assert_eq!(
            st.hub.read_raw_input_data(
                hraw,
                RID_HEADER,
                core::ptr::from_mut(&mut hdr).cast::<u8>(),
                &mut sz,
            ),
            24
        );
        assert_eq!(hdr.w_param, RIM_INPUTSINK);

        let mut raw = RawInputMouseLayout::default();
        let mut raw_sz = 48u32;
        assert_eq!(
            st.hub.read_raw_input_data(
                hraw,
                RID_INPUT,
                core::ptr::from_mut(&mut raw).cast::<u8>(),
                &mut raw_sz,
            ),
            48
        );
        assert_eq!(raw.header.w_param, RIM_INPUTSINK);
    }

    #[test]
    fn user32_drag_detect_loop_handles_release_cancel_and_delayed_drag() {
        let start = PointLayout { x: 50, y: 50 };
        let mut ticks = 0u32;
        let rc_drag = drag_detect_loop(start, || {
            ticks = ticks.saturating_add(1);
            DragPollState {
                button_down: true,
                cursor_pos: if ticks >= 50 {
                    PointLayout { x: 54, y: 50 }
                } else {
                    start
                },
                cancelled: false,
            }
        });
        assert_eq!(rc_drag, 1);
        assert_eq!(ticks, 50);

        let rc_release = drag_detect_loop(start, || DragPollState {
            button_down: false,
            cursor_pos: start,
            cancelled: false,
        });
        assert_eq!(rc_release, 0);

        let rc_cancel = drag_detect_loop(start, || DragPollState {
            button_down: true,
            cursor_pos: start,
            cancelled: true,
        });
        assert_eq!(rc_cancel, 0);
    }

    #[test]
    fn user32_create_icon_indirect_survives_immediate_delete_object() {
        use windows_runtime::input::cursor_bitmap::{BitmapInfoHeaderLayout, IconInfoLayout};

        let bmi = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 4,
            bi_height: -4,
            bi_planes: 1,
            bi_bit_count: 32,
            ..BitmapInfoHeaderLayout::default()
        };
        let mut bits: *mut u8 = core::ptr::null_mut();
        let hbm_color = crate::win32::gdi32::bitmap_dib::create_dib_section(
            0,
            core::ptr::from_ref(&bmi).cast::<u8>(),
            0,
            &mut bits,
            0,
            0,
        );
        assert_ne!(hbm_color, 0);
        assert!(!bits.is_null());
        for px in 0..16usize {
            let red = [0u8, 0, 255, 255];
            // SAFETY: `bits` dialokasikan `create_dib_section` sebesar 4×4×4 = 64 byte.
            unsafe {
                core::ptr::copy_nonoverlapping(red.as_ptr(), bits.add(px * 4), 4);
            }
        }
        let icon_info = IconInfoLayout {
            f_icon: 0,
            x_hotspot: 2,
            y_hotspot: 3,
            pad0: 0,
            hbm_mask: 0,
            hbm_color,
        };
        let hcur = user32_create_icon_indirect(core::ptr::from_ref(&icon_info).cast::<u8>());
        assert_ne!(hcur, 0);

        // Hapus hbmColor segera setelah CreateIconIndirect: snapshot di CursorStore wajib tetap hidup.
        assert_eq!(crate::win32::gdi32::bitmap_dib::delete_object(hbm_color), Some(1));

        let mut out_info = IconInfoLayout::default();
        assert_eq!(
            user32_get_icon_info(hcur, core::ptr::from_mut(&mut out_info).cast::<u8>()),
            1
        );
        assert_eq!(out_info.x_hotspot, 2);
        assert_eq!(out_info.y_hotspot, 3);

        let _ = user32_set_cursor(hcur);
        assert_eq!(user32_get_cursor(), hcur);
        assert_eq!(user32_destroy_icon(hcur), 1);
        assert_eq!(user32_get_cursor(), DEFAULT_CURSOR_HANDLE);
        assert_eq!(
            user32_get_icon_info(hcur, core::ptr::from_mut(&mut out_info).cast::<u8>()),
            0
        );
    }

    #[test]
    fn user32_load_cursor_maps_standard_idc_shapes_and_resolves_get_icon_info() {
        use crate::backend::wayland::protocol::{
            WP_CURSOR_SHAPE_CROSSHAIR, WP_CURSOR_SHAPE_DEFAULT, WP_CURSOR_SHAPE_POINTER,
            WP_CURSOR_SHAPE_TEXT, WP_CURSOR_SHAPE_WAIT,
        };
        let cases = [
            (32512u64, WP_CURSOR_SHAPE_DEFAULT),
            (32513, WP_CURSOR_SHAPE_TEXT),
            (32514, WP_CURSOR_SHAPE_WAIT),
            (32515, WP_CURSOR_SHAPE_CROSSHAIR),
            (32649, WP_CURSOR_SHAPE_POINTER),
        ];
        for (idc, expected_shape) in cases {
            let h = user32_load_cursor_w(0, idc);
            assert_ne!(h, 0);
            assert_eq!(system_shape_for_handle(h), Some(expected_shape));
        }
        assert_eq!(
            resolve_user32_symbol(SymbolLookup::Name("GetIconInfo")).map(|va| va.as_u64()),
            Some((user32_get_icon_info as *const ()).addr() as u64)
        );
    }

    #[test]
    fn user32_create_icon_indirect_rejects_null_and_invalid_bitmaps() {
        use windows_runtime::input::cursor_bitmap::IconInfoLayout;

        assert_eq!(user32_create_icon_indirect(core::ptr::null()), 0);
        let invalid = IconInfoLayout {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            pad0: 0,
            hbm_mask: 0xDEAD_BEEF,
            hbm_color: 0,
        };
        assert_eq!(
            user32_create_icon_indirect(core::ptr::from_ref(&invalid).cast::<u8>()),
            0
        );
    }

    #[test]
    fn user32_cursor_sync_deduplicates_unchanged_state() {
        assert!(should_sync_cursor(None, (DEFAULT_CURSOR_HANDLE, false, 120)));
        assert!(!should_sync_cursor(
            Some((DEFAULT_CURSOR_HANDLE, false, 120)),
            (DEFAULT_CURSOR_HANDLE, false, 120)
        ));
        assert!(should_sync_cursor(
            Some((DEFAULT_CURSOR_HANDLE, false, 120)),
            (DEFAULT_CURSOR_HANDLE, true, 120)
        ));
        assert!(should_sync_cursor(
            Some((DEFAULT_CURSOR_HANDLE, false, 120)),
            (DEFAULT_CURSOR_HANDLE, false, 150)
        ));
    }

    #[test]
    fn user32_get_system_metrics_reports_standard_cursor_and_icon_sizes() {
        assert_eq!(user32_get_system_metrics(11), 32); // SM_CXICON
        assert_eq!(user32_get_system_metrics(12), 32); // SM_CYICON
        assert_eq!(user32_get_system_metrics(13), 32); // SM_CXCURSOR
        assert_eq!(user32_get_system_metrics(14), 32); // SM_CYCURSOR
        assert_eq!(user32_get_system_metrics(49), 16); // SM_CXSMICON
        assert_eq!(user32_get_system_metrics(50), 16); // SM_CYSMICON
    }

    #[test]
    fn user32_register_device_notification_dispatches_wm_devicechange_for_hid_hotplug() {
        let mut st = User32State::new_for_test();
        let hwnd = 0x5151u64;
        let filter = DevBroadcastDeviceInterfaceWLayout {
            dbcc_size: 284,
            dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE,
            dbcc_reserved: 0,
            dbcc_classguid: windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID,
            dbcc_name: [0; 128],
        };
        st.dev_notifications
            .push((0x999, hwnd, filter.dbcc_classguid, false));
        let ri = [RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 5,
            dw_flags: windows_runtime::input::input_fabric::RawInputRegFlags::RIDEV_DEVNOTIFY,
            hwnd_target: hwnd,
        }];
        assert_eq!(st.hub.register_raw_devices(&ri), 1);
        dispatch_gamepad_hotplug_messages(&mut st, hwnd, &[(0, true)]);

        let m1 = st.msg_queue.peek(0, 0, 0, 1);
        let m2 = st.msg_queue.peek(0, 0, 0, 1);
        let m3 = st.msg_queue.peek(0, 0, 0, 1);
        assert_eq!(m1.map(|m| (m.message, m.w_param)), Some((WM_DEVICECHANGE, DBT_DEVICEARRIVAL)));
        assert_ne!(m1.map(|m| m.l_param), Some(0));
        assert_eq!(m2.map(|m| (m.message, m.w_param)), Some((WM_DEVICECHANGE, DBT_DEVNODES_CHANGED)));
        assert_eq!(m3.map(|m| (m.message, m.w_param)), Some((WM_INPUT_DEVICE_CHANGE, GIDC_ARRIVAL)));
    }
}
