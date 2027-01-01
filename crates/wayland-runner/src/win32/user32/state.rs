// Copyright (c) budicuy by dolphin developer 2026
//! `User32State`, manajemen jendela/kelas/timer per-thread, dan entrypoint `pump_wayland_events`.

use super::*;

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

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


#[derive(Clone)]
pub(super) struct WindowExtraMeta {
    pub(super) parent: u64,
    pub(super) ctrl_id: u64,
    pub(super) extra_bytes: [u8; 64],
    pub(super) dlg_ended: bool,
    pub(super) dlg_result: i64,
    pub(super) needs_paint: bool,
    pub(super) text: Vec<u16>,
    pub(super) check_state: u32,
    pub(super) password_char: u16,
    pub(super) font: u64,
    pub(super) is_pressed: bool,
}

impl Default for WindowExtraMeta {
    fn default() -> Self {
        Self {
            parent: 0,
            ctrl_id: 0,
            extra_bytes: [0u8; 64],
            dlg_ended: false,
            dlg_result: 0,
            needs_paint: false,
            text: Vec::new(),
            check_state: 0,
            password_char: 0,
            font: 0,
            is_pressed: false,
        }
    }
}

pub(super) struct SentMessageRequest {
    pub(super) target_tid: u32,
    pub(super) hwnd: u64,
    pub(super) msg: u32,
    pub(super) w_param: u64,
    pub(super) l_param: i64,
    pub(super) done: Arc<AtomicBool>,
    pub(super) result: Arc<AtomicI64>,
}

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
    pub(super) vulkan_hwnds: Vec<u64>,
    pub(super) dc_windows: Vec<(u64, u64)>,
    pub(super) next_dc_handle: u64,
    pub(super) hwnd_owner_tids: Vec<(u64, u32)>,
    pub(super) thread_queues: Vec<(u32, MessageQueue)>,
    pub(super) timers: Vec<Win32Timer>,
    pub(super) next_timer_id: u64,
    pub(super) dev_notifications: Vec<(u64, u64, [u8; 16], bool)>,
    pub(super) next_dev_notif_handle: u64,
    pub(super) win_hooks: Vec<(u64, i32, u64, u32)>,
    pub(super) next_hook_handle: u64,
    pub(super) window_meta: std::collections::HashMap<u64, WindowExtraMeta>,
    pub(super) sent_messages: Vec<SentMessageRequest>,
    pub(super) overlay_ipc: super::overlay_ipc::OverlayIpcState,
}

impl User32State {
    pub(super) fn new_empty() -> Self {
        let mut registry = WindowRegistry::new();
        registry.set_next_hwnd(super::window_ipc::allocate_process_hwnd_base());
        Self {
            registry,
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
            vulkan_hwnds: Vec::new(),
            dc_windows: Vec::new(),
            next_dc_handle: DC_HANDLE_BASE,
            hwnd_owner_tids: Vec::new(),
            thread_queues: Vec::new(),
            timers: Vec::new(),
            next_timer_id: 1,
            dev_notifications: Vec::new(),
            next_dev_notif_handle: 0x5D4E_0000_0000_0001,
            win_hooks: Vec::new(),
            next_hook_handle: 0x5D4F_0000_0000_0001,
            window_meta: std::collections::HashMap::new(),
            sent_messages: Vec::new(),
            overlay_ipc: super::overlay_ipc::OverlayIpcState::default(),
        }
    }

    pub(super) fn get_window_long_ext(&self, hwnd: u64, index: i32) -> u64 {
        if index >= 0 {
            let off = usize::try_from(index).unwrap_or(usize::MAX);
            if off + 8 <= 64
                && let Some(meta) = self.window_meta.get(&hwnd)
            {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&meta.extra_bytes[off..off + 8]);
                return u64::from_le_bytes(arr);
            }
            return 0;
        }
        if index == -12 {
            // GWLP_ID
            return self.window_meta.get(&hwnd).map_or(0, |m| m.ctrl_id);
        }
        if index == -8 {
            // GWLP_HWNDPARENT
            return self.window_meta.get(&hwnd).map_or(0, |m| m.parent);
        }
        self.registry
            .get_window_long(WindowHandle(hwnd), index)
            .unwrap_or(0)
    }

    pub(super) fn set_window_long_ext(&mut self, hwnd: u64, index: i32, value: u64) -> u64 {
        if index >= 0 {
            let off = usize::try_from(index).unwrap_or(usize::MAX);
            if off + 8 <= 64 {
                let meta = self.window_meta.entry(hwnd).or_default();
                let mut old = [0u8; 8];
                old.copy_from_slice(&meta.extra_bytes[off..off + 8]);
                meta.extra_bytes[off..off + 8].copy_from_slice(&value.to_le_bytes());
                return u64::from_le_bytes(old);
            }
            return 0;
        }
        if index == -12 {
            let meta = self.window_meta.entry(hwnd).or_default();
            let old = meta.ctrl_id;
            meta.ctrl_id = value;
            return old;
        }
        if index == -8 {
            let meta = self.window_meta.entry(hwnd).or_default();
            let old = meta.parent;
            meta.parent = value;
            return old;
        }
        self.registry
            .set_window_long(WindowHandle(hwnd), index, value)
            .unwrap_or(0)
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
        MSG_WAKE_CV.notify_all();
    }

    pub(super) fn mark_needs_paint(&mut self, hwnd: u64) {
        if hwnd == 0 || self.message_only_hwnds.contains(&hwnd) {
            return;
        }
        if self.registry.get(WindowHandle(hwnd)).is_some() {
            self.window_meta.entry(hwnd).or_default().needs_paint = true;
            MSG_WAKE_CV.notify_all();
        }
    }

    pub(super) fn clear_needs_paint(&mut self, hwnd: u64) {
        if let Some(meta) = self.window_meta.get_mut(&hwnd) {
            meta.needs_paint = false;
        }
    }

    pub(super) fn find_pending_paint_hwnd(&self, tid: u32, filter_hwnd: u64) -> Option<u64> {
        for &(hwnd, owner_tid) in &self.hwnd_owner_tids {
            if owner_tid != tid {
                continue;
            }
            if filter_hwnd != 0 && hwnd != filter_hwnd {
                continue;
            }
            if self.message_only_hwnds.contains(&hwnd) {
                continue;
            }
            let Some(rec) = self.registry.get(WindowHandle(hwnd)) else {
                continue;
            };
            if (rec.style & WS_VISIBLE) == 0 {
                continue;
            }
            if self.window_meta.get(&hwnd).is_some_and(|m| m.needs_paint) {
                return Some(hwnd);
            }
        }
        None
    }

    pub(super) fn has_pending_sent_for_tid(&self, tid: u32) -> bool {
        self.sent_messages.iter().any(|r| r.target_tid == tid)
    }

    pub(super) fn has_pending_msg_for_tid(&self, tid: u32) -> bool {
        if self.has_pending_sent_for_tid(tid) {
            return true;
        }
        if self.queue_for_tid(tid).is_some_and(|q| !q.is_empty()) {
            return true;
        }
        if self.find_pending_paint_hwnd(tid, 0).is_some() {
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

const WS_POPUP: u32 = 0x8000_0000;
pub(super) const WS_DISABLED: u32 = 0x0800_0000;

/// compute_subsurface_rel_pos - Menghitung offset `(rel_x, rel_y)` dialog terhadap jendela induk.
fn compute_subsurface_rel_pos(
    guard: &User32State,
    hwnd: u64,
    parent_hwnd: u64,
) -> (i32, i32) {
    let Some(rec) = guard.registry.get(WindowHandle(hwnd)) else {
        return (0, 0);
    };
    let w = rec.client_rect.right.saturating_sub(rec.client_rect.left).max(1);
    let h = rec.client_rect.bottom.saturating_sub(rec.client_rect.top).max(1);
    let (px, py, pw, ph) = guard.registry.get(WindowHandle(parent_hwnd)).map_or_else(
        || {
            let (ow, oh) = guard
                .wayland
                .as_ref()
                .map_or((1920, 1080), WaylandConnection::output_dimensions);
            (0, 0, ow, oh)
        },
        |pr| {
            (
                pr.window_rect.left,
                pr.window_rect.top,
                pr.client_rect.right.saturating_sub(pr.client_rect.left).max(1),
                pr.client_rect.bottom.saturating_sub(pr.client_rect.top).max(1),
            )
        },
    );
    let mut rx = rec.window_rect.left.saturating_sub(px);
    let mut ry = rec.window_rect.top.saturating_sub(py);
    // Jika dialog belum diposisikan (`(0,0)`) atau jatuh di luar induk, pusatkan rapi di tengah induk.
    if (rec.window_rect.left == 0 && rec.window_rect.top == 0 && (w < pw || h < ph))
        || rx + w <= 0
        || rx >= pw
        || ry + h <= 0
        || ry >= ph
    {
        rx = (pw - w) / 2;
        ry = (ph - h) / 2;
    }
    (rx, ry)
}

/// find_subsurface_host_toplevel - Mencari jendela induk `xdg_toplevel` untuk menampung dialog sebagai `wl_subsurface`.
fn find_subsurface_host_toplevel(
    guard: &User32State,
    hwnd: u64,
    style: u32,
    class_is_dialog: bool,
) -> Option<(u64, *mut u8, crate::backend::wayland::FractionalScale120, bool)> {
    if guard.vulkan_hwnds.contains(&hwnd) {
        return None;
    }
    let direct_owner = guard.window_meta.get(&hwnd).map_or(0, |m| m.parent);
    let is_popup_or_owned = (style & WS_POPUP) != 0 || direct_owner != 0 || class_is_dialog;
    if !is_popup_or_owned {
        return None;
    }
    // 1) Telusuri rantai `owner` Win32 untuk mencari `xdg_toplevel` induk aktif.
    let mut cur = direct_owner;
    for _ in 0..8 {
        if cur == 0 || cur == hwnd {
            break;
        }
        if let Some(nid) = lookup_native_window_id(&guard.registry, cur)
            && nid != 0
            && let Some((_, ow)) = guard.windows.iter().find(|(id, _)| *id == nid)
        {
            if !ow.xdg_toplevel.is_null() && !ow.surface.is_null() {
                let commit_parent = !guard.vulkan_hwnds.contains(&cur);
                return Some((cur, ow.surface, ow.scale_120(), commit_parent));
            }
            if !ow.parent_surface.is_null()
                && let Some(root_h) = find_hwnd_for_wl_surface(guard, ow.parent_surface)
                && let Some(root_nid) = lookup_native_window_id(&guard.registry, root_h)
                && let Some((_, rw)) = guard.windows.iter().find(|(id, _)| *id == root_nid)
                && !rw.xdg_toplevel.is_null()
            {
                let commit_parent = !guard.vulkan_hwnds.contains(&root_h);
                return Some((root_h, rw.surface, rw.scale_120(), commit_parent));
            }
        }
        cur = guard.window_meta.get(&cur).map_or(0, |m| m.parent);
    }
    // 2) Fallback: jika dialog/popup tak ber-owner eksplisit (mis. owner tersembunyi/0),
    //    tautkan ke jendela game Vulkan utama atau `xdg_toplevel` aktif pertama agar tetap 1 window di Alt+Tab.
    for &vh in guard.vulkan_hwnds.iter().rev() {
        if vh == hwnd {
            continue;
        }
        if let Some(nid) = lookup_native_window_id(&guard.registry, vh)
            && nid != 0
            && let Some((_, vw)) = guard.windows.iter().find(|(id, _)| *id == nid)
            && !vw.xdg_toplevel.is_null()
            && !vw.surface.is_null()
        {
            return Some((vh, vw.surface, vw.scale_120(), false));
        }
    }
    for &(_nid, ref w) in &guard.windows {
        if !w.xdg_toplevel.is_null()
            && !w.surface.is_null()
            && let Some(h) = find_hwnd_for_wl_surface(guard, w.surface)
            && h != hwnd
        {
            let commit_parent = !guard.vulkan_hwnds.contains(&h);
            return Some((h, w.surface, w.scale_120(), commit_parent));
        }
    }
    None
}

/// sync_subsurface_position_in_state - Memperbarui posisi `wl_subsurface` saat dialog dipindahkan via `MoveWindow`/`SetWindowPos`.
pub(super) fn sync_subsurface_position_in_state(guard: &mut User32State, hwnd: u64) {
    let Some(native_id) = lookup_native_window_id(&guard.registry, hwnd) else {
        return;
    };
    if native_id == 0 {
        return;
    }
    let Some(parent_surf) = guard
        .windows
        .iter()
        .find(|(id, _)| *id == native_id)
        .and_then(|(_, w)| (!w.subsurface.is_null()).then_some(w.parent_surface))
    else {
        return;
    };
    let parent_hwnd = find_hwnd_for_wl_surface(guard, parent_surf).unwrap_or(0);
    let (rx, ry) = compute_subsurface_rel_pos(guard, hwnd, parent_hwnd);
    let commit_parent = parent_hwnd != 0 && !guard.vulkan_hwnds.contains(&parent_hwnd);
    if let Some((_, w)) = guard.windows.iter().find(|(id, _)| *id == native_id)
        && let Some(conn) = guard.wayland.as_ref()
    {
        conn.set_subsurface_position(w, rx, ry, commit_parent);
    }
}

/// ensure_wayland_window_for_hwnd - Mengambil atau membuat permukaan Wayland (`xdg_toplevel` atau `wl_subsurface`).
pub(super) fn ensure_wayland_window_for_hwnd(
    guard: &mut User32State,
    hwnd: u64,
) -> Option<(*mut u8, *mut u8)> {
    if guard.message_only_hwnds.contains(&hwnd) || guard.child_hwnds.contains(&hwnd) {
        return None;
    }
    if super::overlay_ipc::resolve_remote_owner(guard, hwnd).is_some() {
        return None;
    }
    if let Some(native_id) = lookup_native_window_id(&guard.registry, hwnd)
        && native_id != 0
        && let Some((_, wl_win)) = guard.windows.iter().find(|(id, _)| *id == native_id)
    {
        let ptrs = (wl_win.display, wl_win.surface);
        if !wl_win.subsurface.is_null() {
            sync_subsurface_position_in_state(guard, hwnd);
        }
        return Some(ptrs);
    }
    let (title_utf8, w, h, style, class_is_dialog) = {
        let rec = guard.registry.get(WindowHandle(hwnd))?;
        let title_utf8 = wide_to_utf8_string(&rec.title);
        let w = rec.client_rect.right.saturating_sub(rec.client_rect.left);
        let h = rec.client_rect.bottom.saturating_sub(rec.client_rect.top);
        let class_is_dialog = wide_to_utf8_string(&rec.class_name) == "#32770";
        (title_utf8, w, h, rec.style, class_is_dialog)
    };
    if w <= 1 || h <= 1 {
        return None;
    }
    let host_info = find_subsurface_host_toplevel(guard, hwnd, style, class_is_dialog);
    let wl_win = if let Some((parent_hwnd, parent_surf, parent_scale, commit_parent)) = host_info {
        let (rx, ry) = compute_subsurface_rel_pos(guard, hwnd, parent_hwnd);
        let top_sibling = guard
            .windows
            .iter()
            .rev()
            .find_map(|(_, w)| {
                if !w.subsurface.is_null() && w.parent_surface == parent_surf {
                    Some(w.surface)
                } else {
                    None
                }
            })
            .unwrap_or(parent_surf);
        let sub_res = ensure_wayland(guard).and_then(|conn| {
            let win = conn.create_subsurface_window(
                parent_surf,
                parent_scale,
                rx,
                ry,
                w,
                h,
                commit_parent,
            )?;
            if top_sibling != parent_surf {
                conn.place_subsurface_above(&win, top_sibling, commit_parent);
            }
            Ok(win)
        });
        match sub_res {
            Ok(win) => win,
            Err(_) => ensure_wayland(guard)
                .and_then(|conn| conn.create_window(&title_utf8, w, h))
                .ok()?,
        }
    } else {
        ensure_wayland(guard)
            .and_then(|conn| conn.create_window(&title_utf8, w, h))
            .ok()?
    };
    let native_id = NEXT_NATIVE_ID.fetch_add(1, Ordering::Relaxed);
    let ptrs = (wl_win.display, wl_win.surface);
    let new_toplevel = wl_win.xdg_toplevel;
    if let Some(rec) = guard.registry.get_mut(WindowHandle(hwnd)) {
        rec.native_handle = native_id;
    } else {
        if let Some(conn) = guard.wayland.as_mut() {
            let _ = conn.dispatch_pending();
            conn.destroy_window(wl_win);
        }
        return None;
    }
    if !new_toplevel.is_null() {
        let mut owner_toplevel: *mut u8 = core::ptr::null_mut();
        let mut cur_owner = guard.window_meta.get(&hwnd).map_or(0, |m| m.parent);
        for _ in 0..8 {
            if cur_owner == 0 || cur_owner == hwnd {
                break;
            }
            if let Some(owner_nid) = lookup_native_window_id(&guard.registry, cur_owner)
                && owner_nid != 0
                && let Some((_, ow)) = guard.windows.iter().find(|(id, _)| *id == owner_nid)
                && !ow.xdg_toplevel.is_null()
                && ow.xdg_toplevel != new_toplevel
            {
                owner_toplevel = ow.xdg_toplevel;
                break;
            }
            cur_owner = guard.window_meta.get(&cur_owner).map_or(0, |m| m.parent);
        }
        if !owner_toplevel.is_null()
            && let Some(conn) = guard.wayland.as_ref()
        {
            conn.set_window_parent(&wl_win, owner_toplevel);
        }
    }
    guard.windows.push((native_id, wl_win));
    guard.active_hwnd = hwnd;
    guard.focus_hwnd = hwnd;
    Some(ptrs)
}

pub(super) fn top_level_hwnd_of(state: &User32State, mut hwnd: u64) -> u64 {
    for _ in 0..16 {
        let Some(rec) = state.registry.get(WindowHandle(hwnd)) else {
            break;
        };
        if (rec.style & WS_CHILD) == 0 {
            break;
        }
        let parent = state.window_meta.get(&hwnd).map_or(0, |m| m.parent);
        if parent == 0 || parent == hwnd {
            break;
        }
        hwnd = parent;
    }
    hwnd
}

pub(super) fn window_screen_origin(state: &User32State, mut hwnd: u64) -> (i32, i32) {
    let mut ox = 0i32;
    let mut oy = 0i32;
    for _ in 0..16 {
        let Some(rec) = state.registry.get(WindowHandle(hwnd)) else {
            break;
        };
        ox = ox.saturating_add(rec.window_rect.left);
        oy = oy.saturating_add(rec.window_rect.top);
        if (rec.style & WS_CHILD) == 0 {
            break;
        }
        let parent = state.window_meta.get(&hwnd).map_or(0, |m| m.parent);
        if parent == 0 || parent == hwnd {
            break;
        }
        hwnd = parent;
    }
    (ox, oy)
}

pub(super) fn child_offset_in_top_level(state: &User32State, mut hwnd: u64) -> (u64, i32, i32) {
    let mut ox = 0i32;
    let mut oy = 0i32;
    for _ in 0..16 {
        let Some(rec) = state.registry.get(WindowHandle(hwnd)) else {
            break;
        };
        if (rec.style & WS_CHILD) == 0 {
            break;
        }
        ox = ox.saturating_add(rec.window_rect.left);
        oy = oy.saturating_add(rec.window_rect.top);
        let parent = state.window_meta.get(&hwnd).map_or(0, |m| m.parent);
        if parent == 0 || parent == hwnd {
            break;
        }
        hwnd = parent;
    }
    (hwnd, ox, oy)
}

pub(super) fn hit_test_window_tree(state: &User32State, top_hwnd: u64, x: i32, y: i32) -> u64 {
    let mut cur = top_hwnd;
    let mut lx = x;
    let mut ly = y;
    for _ in 0..8 {
        let mut hit_child = None;
        for &ch in state.child_hwnds.iter().rev() {
            if state.window_meta.get(&ch).is_some_and(|m| m.parent == cur)
                && let Some(rec) = state.registry.get(WindowHandle(ch))
                && (rec.style & WS_VISIBLE) != 0
                && lx >= rec.window_rect.left
                && lx < rec.window_rect.right
                && ly >= rec.window_rect.top
                && ly < rec.window_rect.bottom
            {
                hit_child = Some((ch, lx - rec.window_rect.left, ly - rec.window_rect.top));
                break;
            }
        }
        if let Some((ch, nx, ny)) = hit_child {
            cur = ch;
            lx = nx;
            ly = ny;
        } else {
            break;
        }
    }
    cur
}

pub(super) fn find_hwnd_for_wl_surface(state: &User32State, surf: *mut u8) -> Option<u64> {
    if surf.is_null() {
        return None;
    }
    let native_id = state
        .windows
        .iter()
        .find_map(|(nid, w)| if w.surface == surf { Some(*nid) } else { None });
    if let Some(nid) = native_id {
        return state.hwnd_owner_tids.iter().rev().find_map(|&(h, _)| {
            if lookup_native_window_id(&state.registry, h) == Some(nid) {
                Some(h)
            } else {
                None
            }
        });
    }
    state
        .overlay_ipc
        .consumed
        .values()
        .find_map(|c| {
            c.native_win
                .as_ref()
                .filter(|w| w.surface == surf)
                .map(|_| c.owner_hwnd)
        })
}

pub(super) fn unmap_software_window_in_state(guard: &mut User32State, hwnd: u64) {
    if guard.vulkan_hwnds.contains(&hwnd)
        || guard.child_hwnds.contains(&hwnd)
        || guard.message_only_hwnds.contains(&hwnd)
    {
        return;
    }
    if let Some(native_id) = lookup_native_window_id(&guard.registry, hwnd)
        && native_id != 0
        && let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id)
    {
        let mut entry = guard.windows.swap_remove(pos);
        let parent_surf = entry.1.parent_surface;
        let commit_parent = !parent_surf.is_null()
            && find_hwnd_for_wl_surface(guard, parent_surf)
                .is_some_and(|ph| !guard.vulkan_hwnds.contains(&ph));
        if let Some(conn) = guard.wayland.as_ref() {
            conn.unmap_window_shm(&mut entry.1, commit_parent);
        }
        guard.windows.push(entry);
    }
}

/// mark_hwnd_vulkan - Menandai `hwnd` dimiliki swapchain Vulkan agar tidak pernah disentuh `wl_shm`.
pub fn mark_hwnd_vulkan(hwnd: u64) {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if !guard.vulkan_hwnds.contains(&hwnd) {
        guard.vulkan_hwnds.push(hwnd);
    }
}

/// window_from_dc_internal - Mencari `HWND` pemilik `HDC` dari tabel DC `user32`.
pub fn window_from_dc_internal(hdc: u64) -> Option<u64> {
    if hdc == 0 {
        return None;
    }
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .dc_windows
        .iter()
        .rev()
        .find_map(|&(dc, hwnd)| {
            if dc == hdc && hwnd != DESKTOP_WINDOW_HANDLE {
                Some(hwnd)
            } else {
                None
            }
        })
}

/// resolve_paint_target_geometry - Memetakan `hwnd` (top-level/child) ke framebuffer top-level dan clip lokal.
pub fn resolve_paint_target_geometry(hwnd: u64) -> Option<(u64, i32, i32, i32, i32, i32, i32)> {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if guard.message_only_hwnds.contains(&hwnd) {
        return None;
    }
    let rec = guard.registry.get(WindowHandle(hwnd))?;
    let clip_w = rec.client_rect.right.saturating_sub(rec.client_rect.left);
    let clip_h = rec.client_rect.bottom.saturating_sub(rec.client_rect.top);
    let (top_hwnd, cx, cy) = child_offset_in_top_level(&guard, hwnd);
    if guard.vulkan_hwnds.contains(&top_hwnd) || guard.message_only_hwnds.contains(&top_hwnd) {
        return None;
    }
    let top_rec = guard.registry.get(WindowHandle(top_hwnd))?;
    let top_w = top_rec.client_rect.right.saturating_sub(top_rec.client_rect.left);
    let top_h = top_rec.client_rect.bottom.saturating_sub(top_rec.client_rect.top);
    Some((top_hwnd, top_w, top_h, cx, cy, clip_w, clip_h))
}

/// present_software_window - Mempresentasikan framebuffer software GDI/GDI+ ke permukaan Wayland `wl_shm`.
pub fn present_software_window(hwnd: u64) {
    let top_hwnd = {
        let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let top = top_level_hwnd_of(&guard, hwnd);
        if guard.vulkan_hwnds.contains(&top) || guard.message_only_hwnds.contains(&top) {
            return;
        }
        let visible = guard
            .registry
            .get(WindowHandle(top))
            .is_some_and(|r| (r.style & WS_VISIBLE) != 0);
        if !visible {
            return;
        }
        top
    };
    let presented = crate::win32::gdi32::canvas::with_window_surface_premul(
        top_hwnd,
        |w, h, pixels| {
            let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            if guard.vulkan_hwnds.contains(&top_hwnd) {
                return;
            }
            if let Some((owner_hwnd, z_depth, (ox, oy))) =
                super::overlay_ipc::resolve_remote_owner_origin(&mut guard, top_hwnd)
            {
                let (cx, cy) = window_screen_origin(&guard, top_hwnd);
                let rel_x = cx.saturating_sub(ox);
                let rel_y = cy.saturating_sub(oy);
                let ok = super::overlay_ipc::publish_overlay_frame(
                    &mut guard,
                    top_hwnd,
                    owner_hwnd,
                    z_depth,
                    rel_x,
                    rel_y,
                    u32::try_from(w).unwrap_or(0),
                    u32::try_from(h).unwrap_or(0),
                    pixels,
                    true,
                );
                if std::env::var_os("WIN64_TRACE").is_some() {
                    eprintln!("[OVERLAY-PUB] child={top_hwnd:#x} owner={owner_hwnd:#x} z={z_depth} ({rel_x},{rel_y}) {w}x{h} ok={ok}");
                }
                return;
            }
            if ensure_wayland_window_for_hwnd(&mut guard, top_hwnd).is_none() {
                if std::env::var_os("WIN64_TRACE").is_some() {
                    eprintln!("[PRESENT] hwnd={hwnd:#x} top={top_hwnd:#x} NO_WL_WIN");
                }
                return;
            }
            let Some(native_id) = lookup_native_window_id(&guard.registry, top_hwnd) else {
                return;
            };
            if let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id) {
                let mut entry = guard.windows.swap_remove(pos);
                if let Some(conn) = guard.wayland.as_ref() {
                    let ok = conn.present_window_shm(&mut entry.1, w, h, pixels);
                    if std::env::var_os("WIN64_TRACE").is_some() {
                        let nz_alpha = pixels.as_chunks::<4>().0.iter().filter(|p| p[3] != 0).count();
                        let nz_rgb = pixels
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .filter(|p| (p[0] | p[1] | p[2]) != 0)
                            .count();
                        eprintln!("[PRESENT] hwnd={hwnd:#x} top={top_hwnd:#x} {w}x{h} ok={ok} nz_alpha={nz_alpha} nz_rgb={nz_rgb}");
                    }
                }
                guard.windows.push(entry);
            }
        },
    );
    if presented.is_none() && std::env::var_os("WIN64_TRACE").is_some() {
        eprintln!("[PRESENT] hwnd={hwnd:#x} top={top_hwnd:#x} NO_SURFACE");
    }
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
    let Ok(guard) = state_lock().try_lock() else {
        return;
    };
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

