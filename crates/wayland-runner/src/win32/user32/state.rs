// Copyright (c) budicuy by dolphin developer 2026
//! `User32State`, manajemen jendela/kelas/timer per-thread, dan entrypoint `pump_wayland_events`.

use super::*;

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

use smallvec::SmallVec;
use windows_runtime::core::unicode::utf16le_to_utf8;
use windows_runtime::input::window_types::{
    KeyStateTable, MessageQueue, MsgLayout, PointLayout, RectLayout, WindowHandle, WindowRegistry,
};
use windows_runtime::Win32Error;

use crate::backend::input::hub::InputHub;

use crate::backend::wayland::{
    WaylandConnection, WaylandWindowHandle,
};
use crate::backend::input::xkb::ModifierFlags;


pub(super) struct User32State {
    pub(super) registry: WindowRegistry,
    pub(super) wayland: Option<WaylandConnection>,
    pub(super) windows: Vec<(u64, Box<WaylandWindowHandle>)>,
    pub(super) msg_queue: MessageQueue,
    pub(super) key_state: KeyStateTable,
    pub(super) kbd_bytes: [u8; 256],
    pub(super) modifiers: ModifierFlags,
    pub(super) hub: InputHub,
    pub(super) has_cursor_pos: bool,
    pub(super) locked_hwnd: u64,
    pub(super) next_cursor_handle: u64,
    pub(super) custom_cursors: std::collections::HashMap<u64, CursorRecord>,
    pub(super) last_synced_cursor: Option<(u64, bool, u32)>,
    pub(super) cursor_pos: PointLayout,
    pub(super) last_msg_pos: PointLayout,
    pub(super) last_msg_time: u32,
    pub(super) active_hwnd: u64,
    pub(super) focus_hwnd: u64,
    pub(super) capture_hwnd: u64,
    pub(super) message_only_hwnds: Vec<u64>,
    pub(super) child_hwnds: Vec<u64>,
    pub(super) dc_windows: Vec<(u64, u64)>,
    pub(super) next_dc_handle: u64,
    pub(super) hwnd_owner_tids: Vec<(u64, u32)>,
    pub(super) thread_queues: Vec<(u32, MessageQueue)>,
    pub(super) timers: Vec<Win32Timer>,
    pub(super) next_timer_id: u64,
    pub(super) dev_notifications: Vec<(u64, u64, [u8; 16], bool)>,
    pub(super) next_dev_notif_handle: u64,
}

impl User32State {
    pub(super) fn new_empty() -> Self {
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

    pub(super) fn push_msg_coalesced(&mut self, hwnd: u64, msg: MsgLayout) {
        if let Some(tid) = self.owner_tid_for_hwnd(hwnd) {
            self.queue_for_tid_mut(tid).push_or_coalesce_mousemove(msg);
        } else {
            self.msg_queue.push_or_coalesce_mousemove(msg);
        }
        MSG_WAKE_CV.notify_all();
    }

    pub(super) fn owner_tid_for_hwnd(&self, hwnd: u64) -> Option<u32> {
        if hwnd == 0 {
            return None;
        }
        self.hwnd_owner_tids
            .iter()
            .rev()
            .find_map(|&(h, tid)| if h == hwnd { Some(tid) } else { None })
    }

    pub(super) fn queue_for_tid_mut(&mut self, tid: u32) -> &mut MessageQueue {
        if let Some(pos) = self.thread_queues.iter().position(|(t, _)| *t == tid) {
            return &mut self.thread_queues[pos].1;
        }
        self.thread_queues.push((tid, MessageQueue::new()));
        let last = self.thread_queues.len().saturating_sub(1);
        &mut self.thread_queues[last].1
    }

    pub(super) fn queue_for_tid(&self, tid: u32) -> Option<&MessageQueue> {
        self.thread_queues
            .iter()
            .find(|(t, _)| *t == tid)
            .map(|(_, q)| q)
    }

    pub(super) fn push_msg_for_hwnd(&mut self, hwnd: u64, msg: MsgLayout) {
        if let Some(tid) = self.owner_tid_for_hwnd(hwnd) {
            self.queue_for_tid_mut(tid).push(msg);
        } else {
            self.msg_queue.push(msg);
        }
    }

    pub(super) fn has_pending_msg_for_tid(&self, tid: u32) -> bool {
        if self.queue_for_tid(tid).is_some_and(|q| !q.is_empty()) {
            return true;
        }
        self.hwnd_owner_tids.is_empty() && !self.msg_queue.is_empty()
    }

    pub(super) fn pump_expired_timers_for_tid(&mut self, tid: u32) {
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

    pub(super) fn next_timer_wait_for_tid(&self, tid: u32) -> Option<std::time::Duration> {
        let now = std::time::Instant::now();
        self.timers
            .iter()
            .filter(|t| t.owner_tid == tid)
            .map(|t| t.next_fire.saturating_duration_since(now))
            .min()
    }

    #[cfg(test)]
    pub(super) fn new_for_test() -> Self {
        Self::new_empty()
    }
}

pub(super) static USER32_STATE: OnceLock<Mutex<User32State>> = OnceLock::new();
pub(super) static MSG_WAKE_CV: Condvar = Condvar::new();
pub(super) static NEXT_NATIVE_ID: AtomicU64 = AtomicU64::new(1);

pub(super) fn state_lock() -> &'static Mutex<User32State> {
    USER32_STATE.get_or_init(|| Mutex::new(User32State::new_empty()))
}

pub(super) fn ensure_wayland(state: &mut User32State) -> Result<&mut WaylandConnection, String> {
    if state.wayland.is_none() {
        let conn = WaylandConnection::connect()?;
        state.wayland = Some(conn);
    }
    state
        .wayland
        .as_mut()
        .ok_or_else(|| "Wayland connection missing".to_string())
}

pub(super) fn is_atom_ptr(ptr: *const u16) -> Option<u16> {
    let addr = ptr.addr();
    if (1..=0xFFFF).contains(&addr) {
        u16::try_from(addr).ok()
    } else {
        None
    }
}

pub(super) fn read_wide_cstr(ptr: *const u16, max_len: usize) -> SmallVec<[u16; 64]> {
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

pub(super) fn wide_to_utf8_string(units: &[u16]) -> String {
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
pub(super) fn ensure_wayland_window_for_hwnd(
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

pub(super) extern "win64" fn user32_adjust_window_rect_ex(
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

pub(super) extern "win64" fn user32_change_display_settings_ex_w(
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

