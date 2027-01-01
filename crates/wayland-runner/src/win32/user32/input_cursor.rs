// Copyright (c) budicuy by dolphin developer 2026
//! `ClipCursor`, `DragDetect`, Raw Input APIs, `SetCursor`, dan `CreateIconIndirect`.

use super::*;

use std::sync::Mutex;

use smallvec::SmallVec;
use windows_runtime::input::window_types::{
    PointLayout, RectLayout,
};

use crate::backend::input::hub::RawDeviceListEntryLayout;

use crate::backend::wayland::WaylandConnection;


pub(super) extern "win64" fn user32_clip_cursor(rect: *const RectLayout) -> i32 {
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

pub(super) extern "win64" fn user32_get_clip_cursor(rect_out: *mut RectLayout) -> i32 {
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
pub(super) struct DragPollState {
    pub(super) button_down: bool,
    pub(super) cursor_pos: PointLayout,
    pub(super) cancelled: bool,
}

pub(super) fn drag_detect_loop(pt: PointLayout, mut poll: impl FnMut() -> DragPollState) -> i32 {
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

pub(super) extern "win64" fn user32_drag_detect(_hwnd: u64, pt: PointLayout) -> i32 {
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

pub(super) extern "win64" fn user32_swap_mouse_button(swap: i32) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let prev = i32::from(guard.hub.swap_mouse_buttons);
    guard.hub.swap_mouse_buttons = swap != 0;
    prev
}

pub(super) extern "win64" fn user32_register_raw_input_devices(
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

pub(super) extern "win64" fn user32_show_cursor(show: i32) -> i32 {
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

pub(super) extern "win64" fn user32_set_cursor(hcursor: u64) -> u64 {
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

pub(super) extern "win64" fn user32_get_cursor() -> u64 {
    state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .hub
        .pointer_fsm
        .current_cursor()
}

pub(super) extern "win64" fn user32_create_icon_indirect(icon_info: *const u8) -> u64 {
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
    if std::env::var_os("WIN64_TRACE").is_some() {
        eprintln!(
            "[CURSOR] CreateIconIndirect fIcon={} {}x{} hs=({},{}) color_h={:?} color_bpp={:?} mask_h={:?}",
            info.f_icon,
            converted.width,
            converted.height,
            converted.hotspot_x,
            converted.hotspot_y,
            color_snap.as_ref().map(|s| s.height),
            color_snap.as_ref().map(|s| s.bit_count),
            mask_snap.as_ref().map(|s| s.height),
        );
    }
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
/// Dipanggil dari `user32_wave5b::resolve_user32_ext_symbol`.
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

pub(super) extern "win64" fn user32_destroy_icon(hicon: u64) -> i32 {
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
pub(super) fn collect_raw_hid_devices() -> Vec<(u64, u16, u16)> {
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

pub(super) extern "win64" fn user32_get_raw_input_device_list(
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
pub(super) extern "win64" fn user32_get_raw_input_buffer(data: *mut u8, size: *mut u32, hdr: u32) -> u32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    pump_wayland_into_state(&mut guard);
    guard.hub.drain_raw_input_buffer(data, size, hdr)
}
pub(super) extern "win64" fn user32_get_raw_input_data(
    hraw: u64,
    command: u32,
    data: *mut u8,
    size: *mut u32,
    _hdr: u32,
) -> u32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.hub.read_raw_input_data(hraw, command, data, size)
}
pub(super) extern "win64" fn user32_get_raw_input_device_info_w(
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

pub(super) extern "win64" fn user32_get_raw_input_device_info_a(
    h_device: u64,
    command: u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    const RIDI_DEVICENAME: u32 = 0x2000_0007;
    if command != RIDI_DEVICENAME {
        return user32_get_raw_input_device_info_w(h_device, command, data, size);
    }
    if size.is_null() {
        return u32::MAX;
    }
    let mut w_count = 0u32;
    let probe = user32_get_raw_input_device_info_w(
        h_device,
        RIDI_DEVICENAME,
        core::ptr::null_mut(),
        &mut w_count,
    );
    if probe == u32::MAX {
        return u32::MAX;
    }
    if data.is_null() {
        // SAFETY: `size` non-null writable 4 byte.
        unsafe { size.write_unaligned(w_count) };
        return 0;
    }
    // SAFETY: `size` non-null readable 4 byte.
    let cap = unsafe { size.read_unaligned() };
    if cap < w_count {
        // SAFETY: `size` non-null writable 4 byte.
        unsafe { size.write_unaligned(w_count) };
        return u32::MAX;
    }
    let n = usize::try_from(w_count).unwrap_or(0);
    let mut wbuf = vec![0u16; n];
    let mut w_cap = w_count;
    let got = user32_get_raw_input_device_info_w(
        h_device,
        RIDI_DEVICENAME,
        wbuf.as_mut_ptr().cast::<u8>(),
        &mut w_cap,
    );
    if got == u32::MAX {
        return u32::MAX;
    }
    let copy_len = usize::try_from(got).unwrap_or(0).min(n);
    // SAFETY: `data` writable sepanjang `cap >= w_count >= copy_len` byte.
    unsafe {
        for (i, &u) in wbuf[..copy_len].iter().enumerate() {
            data.add(i).write(u8::try_from(u & 0xFF).unwrap_or(b'?'));
        }
    }
    got
}

pub(super) extern "win64" fn user32_enable_non_client_dpi_scaling(_hwnd: u64) -> i32 {
    1
}

pub(super) extern "win64" fn user32_disable_process_windows_ghosting() {}
pub(super) extern "win64" fn user32_get_last_input_info(info: *mut u8) -> i32 {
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
pub(super) extern "win64" fn user32_get_kbd_layout_name_w(buf: *mut u16) -> i32 {
    if buf.is_null() {
        return 0;
    }
    let us: [u16; 9] = [b'0' as u16, b'0' as u16, b'0' as u16, b'0' as u16, b'0' as u16, b'4' as u16, b'0' as u16, b'9' as u16, 0];
    // SAFETY: `buf` memiliki kapasitas `KL_NAMELENGTH` (9 unit `u16`).
    unsafe { core::ptr::copy_nonoverlapping(us.as_ptr(), buf, 9) };
    1
}
pub(super) extern "win64" fn user32_wsprintf_w(buf: *mut u16, fmt: *const u16) -> i32 {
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


pub(super) const CF_TEXT: u32 = 1;
pub(super) const CF_UNICODETEXT: u32 = 13;

pub(super) struct SharedClipboardCache {
    pub(super) text_utf8: String,
    pub(super) seq: u32,
    pub(super) last_hash: u64,
    pub(super) unicode_heap_ptr: usize,
    pub(super) ansi_heap_ptr: usize,
    pub(super) unicode_fallback: Vec<u16>,
    pub(super) ansi_fallback: Vec<u8>,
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

pub(super) static CLIPBOARD_STATE: Mutex<SharedClipboardCache> = Mutex::new(SharedClipboardCache::new());

pub(super) fn clipboard_file_path() -> Option<std::path::PathBuf> {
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

pub(super) fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

pub(super) fn refresh_clipboard_from_ipc(cache: &mut SharedClipboardCache) {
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

pub(super) fn free_cached_heap_ptr(slot: &mut usize) {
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

