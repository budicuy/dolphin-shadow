// Copyright (c) budicuy by dolphin developer 2026
//! Sinkronisasi consumer `wl_subsurface` dan forwarding input Wayland untuk overlay.

use super::*;

type HeaderSnapshot = (u32, u32, u64, u64, u32, bool, i32, i32, u32, u32, u32);

pub(super) fn read_header_snapshot(mapping: NonNull<u8>) -> Option<HeaderSnapshot> {
    for _ in 0..3 {
        // SAFETY: `mapping` dipetakan sebesar minimal `OVERLAY_HEADER_SIZE`.
        unsafe {
            let hdr = &*mapping.as_ptr().cast::<OverlayShmHeader>();
            if hdr.magic != OVERLAY_MAGIC || hdr.version != OVERLAY_VERSION {
                return None;
            }
            let s1 = hdr.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                continue;
            }
            fence(Ordering::Acquire);
            let generation = hdr.generation.load(Ordering::Acquire);
            let owner = hdr.owner_hwnd;
            let child = hdr.child_hwnd;
            let pid = hdr.child_pid;
            let vis = hdr.visible.load(Ordering::Acquire) != 0;
            let x = hdr.x;
            let y = hdr.y;
            let w = hdr.width;
            let h = hdr.height;
            let z = hdr.z_depth;
            fence(Ordering::Acquire);
            let s2 = hdr.seq.load(Ordering::Acquire);
            if s1 == s2 {
                return Some((s1, generation, owner, child, pid, vis, x, y, w, h, z));
            }
        }
    }
    None
}

fn parse_overlay_filename(path: &Path) -> Option<(u64, u64)> {
    if path.extension().and_then(|e| e.to_str()) != Some("shm") {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    let (owner_hex, child_hex) = stem.split_once('_')?;
    let owner = u64::from_str_radix(owner_hex, 16).ok()?;
    let child = u64::from_str_radix(child_hex, 16).ok()?;
    Some((owner, child))
}

fn send_event_to_overlay(state: &mut User32State, key: (u64, u64), ev: OverlayInputEvent) {
    let Some(entry) = state.overlay_ipc.consumed.get(&key) else {
        return;
    };
    let evt_path = entry.evt_path.clone();
    if state.overlay_ipc.send_sock.is_none() {
        let sock = UnixDatagram::unbound().ok();
        if let Some(s) = sock.as_ref() {
            let _ = s.set_nonblocking(true);
        }
        state.overlay_ipc.send_sock = sock;
    }
    if let Some(sock) = state.overlay_ipc.send_sock.as_ref() {
        let bytes = ev.to_bytes();
        let _ = sock.send_to(&bytes, &evt_path);
    }
}

pub(super) fn checked_overlay_alpha_offset(
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    client_x: i32,
    client_y: i32,
    mapped_len: usize,
) -> Option<usize> {
    if width == 0 || height == 0 {
        return None;
    }
    let dx = client_x.checked_sub(x)?;
    let dy = client_y.checked_sub(y)?;
    let lx = u32::try_from(dx).ok()?;
    let ly = u32::try_from(dy).ok()?;
    if lx >= width || ly >= height {
        return None;
    }
    let row = usize::try_from(ly).ok()?.checked_mul(usize::try_from(width).ok()?)?;
    let pixel = row.checked_add(usize::try_from(lx).ok()?)?;
    let off = OVERLAY_HEADER_SIZE.checked_add(pixel.checked_mul(4)?)?.checked_add(3)?;
    (off < mapped_len).then_some(off)
}

pub(super) fn hit_test_consumed_overlay(
    state: &User32State,
    owner_hwnd: u64,
    client_x: i32,
    client_y: i32,
) -> Option<(u64, u64)> {
    let mut candidates: Vec<(u32, u64, &ConsumerOverlay)> = state
        .overlay_ipc
        .consumed
        .values()
        .filter(|c| c.owner_hwnd == owner_hwnd && c.visible)
        .map(|c| (c.z_depth, c.child_hwnd, c))
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, c) in candidates {
        let Some(off) = checked_overlay_alpha_offset(
            c.width,
            c.height,
            c.x,
            c.y,
            client_x,
            client_y,
            c.mapped_len.get(),
        ) else {
            continue;
        };
        // SAFETY: `checked_overlay_alpha_offset` menjamin `off < c.mapped_len` di dalam pemetaan `PROT_READ`.
        let alpha = unsafe { c.mapping.as_ptr().add(off).read_volatile() };
        if alpha > 0 {
            return Some((c.owner_hwnd, c.child_hwnd));
        }
    }
    None
}

/// maybe_forward_wayland_event - Mengintersepsi event input untuk diteruskan ke `wl_subsurface` lintas-proses.
///
/// Mengembalikan `true` bila event sudah ditangani overlay dan tidak boleh dikirim ke jendela game.
pub(in crate::win32::user32) fn maybe_forward_wayland_event(
    state: &mut User32State,
    ptr_top: u64,
    kbd_top: u64,
    ev: &WaylandInputEvent,
) -> bool {
    if !state.overlay_ipc.has_visible_consumed() {
        state.overlay_ipc.focused_overlay = None;
        state.overlay_ipc.captured_overlay = None;
        return false;
    }
    match ev {
        WaylandInputEvent::Modifiers { mods } => {
            if let Some(key) = state.overlay_ipc.focused_overlay {
                send_event_to_overlay(
                    state,
                    key,
                    OverlayInputEvent {
                        kind: OVL_EVT_MODIFIERS,
                        pressed: 0,
                        mods: encode_mods(*mods),
                        text_len: 0,
                        key_or_btn: 0,
                        x: 0,
                        y: 0,
                        v_delta_120: 0,
                        h_delta_120: 0,
                        time_ms: state.last_msg_time,
                        owner_hwnd: key.0,
                        child_hwnd: key.1,
                        text: [0; 8],
                    },
                );
            }
            false
        }
        WaylandInputEvent::PointerMotion { x, y, time_ms } => {
            let scale = lookup_native_window_id(&state.registry, ptr_top)
                .and_then(|nid| state.windows.iter().find(|(id, _)| *id == nid))
                .map_or(crate::backend::wayland::FractionalScale120::UNITY, |(_, w)| {
                    w.scale_120()
                });
            let (cw, ch) = state
                .registry
                .get(WindowHandle(ptr_top))
                .map(|r| {
                    (
                        r.client_rect.right.saturating_sub(r.client_rect.left),
                        r.client_rect.bottom.saturating_sub(r.client_rect.top),
                    )
                })
                .filter(|(w, h)| *w > 0 && *h > 0)
                .unwrap_or((1920, 1080));
            let client_pt =
                super::super::cursor_sync::map_logical_pointer_to_client(*x, *y, scale, cw, ch);
            let (ox, oy) = super::super::state::window_screen_origin(state, ptr_top);
            let screen_pt = PointLayout {
                x: ox.saturating_add(client_pt.x),
                y: oy.saturating_add(client_pt.y),
            };
            let target = state
                .overlay_ipc
                .captured_overlay
                .filter(|k| k.0 == ptr_top)
                .or_else(|| hit_test_consumed_overlay(state, ptr_top, client_pt.x, client_pt.y));
            if let Some(key) = target {
                state.has_cursor_pos = true;
                state.cursor_pos = screen_pt;
                state.last_msg_time = *time_ms;
                send_event_to_overlay(
                    state,
                    key,
                    OverlayInputEvent {
                        kind: OVL_EVT_MOTION,
                        pressed: 0,
                        mods: encode_mods(state.modifiers),
                        text_len: 0,
                        key_or_btn: 0,
                        x: screen_pt.x,
                        y: screen_pt.y,
                        v_delta_120: 0,
                        h_delta_120: 0,
                        time_ms: *time_ms,
                        owner_hwnd: key.0,
                        child_hwnd: key.1,
                        text: [0; 8],
                    },
                );
                return true;
            }
            false
        }
        WaylandInputEvent::PointerButton {
            button,
            pressed,
            time_ms,
        } => {
            let screen_pt = state.cursor_pos;
            let (ox, oy) = super::super::state::window_screen_origin(state, ptr_top);
            let cx = screen_pt.x.saturating_sub(ox);
            let cy = screen_pt.y.saturating_sub(oy);
            let target = if !*pressed {
                state
                    .overlay_ipc
                    .captured_overlay
                    .filter(|k| k.0 == ptr_top)
                    .or_else(|| hit_test_consumed_overlay(state, ptr_top, cx, cy))
            } else {
                hit_test_consumed_overlay(state, ptr_top, cx, cy)
            };
            if let Some(key) = target {
                if *pressed {
                    state.overlay_ipc.focused_overlay = Some(key);
                    state.overlay_ipc.captured_overlay = Some(key);
                } else {
                    state.overlay_ipc.captured_overlay = None;
                }
                state.last_msg_time = *time_ms;
                send_event_to_overlay(
                    state,
                    key,
                    OverlayInputEvent {
                        kind: OVL_EVT_BUTTON,
                        pressed: u8::from(*pressed),
                        mods: encode_mods(state.modifiers),
                        text_len: 0,
                        key_or_btn: *button,
                        x: screen_pt.x,
                        y: screen_pt.y,
                        v_delta_120: 0,
                        h_delta_120: 0,
                        time_ms: *time_ms,
                        owner_hwnd: key.0,
                        child_hwnd: key.1,
                        text: [0; 8],
                    },
                );
                return true;
            }
            if *pressed {
                if let Some(prev) = state.overlay_ipc.focused_overlay.take() {
                    send_event_to_overlay(
                        state,
                        prev,
                        OverlayInputEvent {
                            kind: OVL_EVT_FOCUS_LOST,
                            pressed: 0,
                            mods: 0,
                            text_len: 0,
                            key_or_btn: 0,
                            x: 0,
                            y: 0,
                            v_delta_120: 0,
                            h_delta_120: 0,
                            time_ms: *time_ms,
                            owner_hwnd: prev.0,
                            child_hwnd: prev.1,
                            text: [0; 8],
                        },
                    );
                }
                state.overlay_ipc.captured_overlay = None;
            }
            false
        }
        WaylandInputEvent::PointerAxis {
            vertical_delta_120,
            horizontal_delta_120,
            time_ms,
        } => {
            let screen_pt = state.cursor_pos;
            let (ox, oy) = super::super::state::window_screen_origin(state, ptr_top);
            let cx = screen_pt.x.saturating_sub(ox);
            let cy = screen_pt.y.saturating_sub(oy);
            let target = hit_test_consumed_overlay(state, ptr_top, cx, cy)
                .or_else(|| state.overlay_ipc.focused_overlay.filter(|k| k.0 == ptr_top));
            if let Some(key) = target {
                state.last_msg_time = *time_ms;
                send_event_to_overlay(
                    state,
                    key,
                    OverlayInputEvent {
                        kind: OVL_EVT_AXIS,
                        pressed: 0,
                        mods: encode_mods(state.modifiers),
                        text_len: 0,
                        key_or_btn: 0,
                        x: screen_pt.x,
                        y: screen_pt.y,
                        v_delta_120: *vertical_delta_120,
                        h_delta_120: *horizontal_delta_120,
                        time_ms: *time_ms,
                        owner_hwnd: key.0,
                        child_hwnd: key.1,
                        text: [0; 8],
                    },
                );
                return true;
            }
            false
        }
        WaylandInputEvent::Key {
            key,
            pressed,
            time_ms,
            key_text,
        } => {
            let Some(ovl_key) = state
                .overlay_ipc
                .focused_overlay
                .filter(|k| k.0 == kbd_top)
            else {
                return false;
            };
            let mut text = [0u8; 8];
            let text_len = match *key_text {
                XkbKeyText::NoKeymap => 0u8,
                XkbKeyText::NoChar => 1u8,
                XkbKeyText::Char(cp) => {
                    let bytes = cp.to_le_bytes();
                    text[..4].copy_from_slice(&bytes);
                    2u8
                }
            };
            state.last_msg_time = *time_ms;
            send_event_to_overlay(
                state,
                ovl_key,
                OverlayInputEvent {
                    kind: OVL_EVT_KEY,
                    pressed: u8::from(*pressed),
                    mods: encode_mods(state.modifiers),
                    text_len,
                    key_or_btn: *key,
                    x: 0,
                    y: 0,
                    v_delta_120: 0,
                    h_delta_120: 0,
                    time_ms: *time_ms,
                    owner_hwnd: ovl_key.0,
                    child_hwnd: ovl_key.1,
                    text,
                },
            );
            true
        }
        WaylandInputEvent::FocusLost => {
            if let Some(prev) = state.overlay_ipc.focused_overlay.take() {
                send_event_to_overlay(
                    state,
                    prev,
                    OverlayInputEvent {
                        kind: OVL_EVT_FOCUS_LOST,
                        pressed: 0,
                        mods: 0,
                        text_len: 0,
                        key_or_btn: 0,
                        x: 0,
                        y: 0,
                        v_delta_120: 0,
                        h_delta_120: 0,
                        time_ms: state.last_msg_time,
                        owner_hwnd: prev.0,
                        child_hwnd: prev.1,
                        text: [0; 8],
                    },
                );
            }
            state.overlay_ipc.captured_overlay = None;
            false
        }
        WaylandInputEvent::RelativeMotion { .. } => state.overlay_ipc.focused_overlay.is_some(),
        _ => false,
    }
}

fn destroy_consumer_wl_win(
    wayland: Option<&mut crate::backend::wayland::WaylandConnection>,
    entry: &mut ConsumerOverlay,
) {
    if let Some(wl_win) = entry.native_win.take()
        && let Some(conn) = wayland
    {
        conn.destroy_window(wl_win);
    }
    entry.parent_surface = core::ptr::null_mut();
}

/// sync_consumer_overlays - Memindai & merender overlay lintas-proses sebagai `wl_subsurface` di atas jendela game.
pub(in crate::win32::user32) fn sync_consumer_overlays(state: &mut User32State) {
    if state.wayland.is_none() || state.windows.is_empty() {
        return;
    }
    let Some(dir) = overlays_dir() else {
        return;
    };
    let now = Instant::now();
    let do_scan = state
        .overlay_ipc
        .last_dir_scan
        .is_none_or(|t| now.duration_since(t) >= DIR_SCAN_INTERVAL);
    if do_scan {
        state.overlay_ipc.last_dir_scan = Some(now);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for dirent in entries.flatten() {
                let path = dirent.path();
                let Some((owner_hwnd, child_hwnd)) = parse_overlay_filename(&path) else {
                    continue;
                };
                if !state.registry.is_window(WindowHandle(owner_hwnd)) {
                    continue;
                }
                let key = (owner_hwnd, child_hwnd);
                let meta_ino = std::fs::metadata(&path).ok().map(|m| m.ino());
                let need_open = match (state.overlay_ipc.consumed.get(&key), meta_ino) {
                    (None, Some(_)) => true,
                    (Some(cur), Some(ino)) => cur.inode != ino,
                    _ => false,
                };
                if need_open
                    && let Some((mapping, mapped_len, inode)) = mmap_ro_file(&path)
                {
                        if let Some((_s, _g, oh, ch, pid, _vis, x, y, w, h, z)) =
                            read_header_snapshot(mapping)
                            && oh == owner_hwnd
                            && ch == child_hwnd
                            && process_alive(pid)
                        {
                            let (_, evt_path) = overlay_paths(&dir, owner_hwnd, child_hwnd);
                            let (old_win, old_ps) = state
                                .overlay_ipc
                                .consumed
                                .remove(&key)
                                .map_or((None, core::ptr::null_mut()), |mut old| {
                                    (old.native_win.take(), old.parent_surface)
                                });
                            state.overlay_ipc.consumed.insert(
                                key,
                                ConsumerOverlay {
                                    owner_hwnd,
                                    child_hwnd,
                                    shm_path: path,
                                    evt_path,
                                    mapping,
                                    mapped_len,
                                    inode,
                                    last_seq: u32::MAX,
                                    last_gen: 0,
                                    x,
                                    y,
                                    width: w,
                                    height: h,
                                    z_depth: z,
                                    child_pid: pid,
                                    visible: false,
                                    native_win: old_win,
                                    parent_surface: old_ps,
                                },
                            );
                        } else {
                            unmap_region(mapping, mapped_len);
                        }
                }
            }
        }
    }

    if state.overlay_ipc.consumed.is_empty() {
        return;
    }

    // 1) Kumpulkan overlay yang mati / file terhapus / `gen` berganti (resize).
    let mut dead_keys: Vec<(u64, u64)> = Vec::new();
    let mut reopen_keys: Vec<(u64, u64)> = Vec::new();
    for (&key, entry) in &state.overlay_ipc.consumed {
        if !state.registry.is_window(WindowHandle(entry.owner_hwnd))
            || !entry.shm_path.exists()
            || !process_alive(entry.child_pid)
        {
            dead_keys.push(key);
            continue;
        }
        if let Some((_s, generation, _, _, _, _, _, _, _, _, _)) =
            read_header_snapshot(entry.mapping)
            && entry.last_gen != 0
            && generation != entry.last_gen
        {
            reopen_keys.push(key);
        }
    }
    for key in dead_keys {
        if let Some(mut entry) = state.overlay_ipc.consumed.remove(&key) {
            destroy_consumer_wl_win(state.wayland.as_mut(), &mut entry);
        }
        if state.overlay_ipc.focused_overlay == Some(key) {
            state.overlay_ipc.focused_overlay = None;
        }
        if state.overlay_ipc.captured_overlay == Some(key) {
            state.overlay_ipc.captured_overlay = None;
        }
    }
    for key in reopen_keys {
        let Some(old_path) = state.overlay_ipc.consumed.get(&key).map(|e| e.shm_path.clone())
        else {
            continue;
        };
        if let Some((mapping, mapped_len, inode)) = mmap_ro_file(&old_path) {
            if let Some(entry) = state.overlay_ipc.consumed.get_mut(&key) {
                let old_ptr = entry.mapping;
                let old_len = entry.mapped_len;
                entry.mapping = mapping;
                entry.mapped_len = mapped_len;
                entry.inode = inode;
                entry.last_seq = u32::MAX;
                unmap_region(old_ptr, old_len);
            } else {
                unmap_region(mapping, mapped_len);
            }
        }
    }

    // 2) Terapkan update posisi/visibilitas/piksel untuk tiap overlay yang `seq`-nya berubah.
    let keys: Vec<(u64, u64)> = state.overlay_ipc.consumed.keys().copied().collect();
    for key in keys {
        let Some(entry) = state.overlay_ipc.consumed.get(&key) else {
            continue;
        };
        let Some(parent_nid) = lookup_native_window_id(&state.registry, entry.owner_hwnd) else {
            continue;
        };
        let Some((parent_surf, parent_scale)) = state
            .windows
            .iter()
            .find(|(id, _)| *id == parent_nid)
            .map(|(_, w)| (w.surface, w.scale_120()))
        else {
            continue;
        };
        if parent_surf.is_null() {
            continue;
        }
        let commit_parent = !state.vulkan_hwnds.contains(&entry.owner_hwnd);

        let Some((seq, generation, _, _, pid, vis, x, y, w, h, z)) =
            read_header_snapshot(entry.mapping)
        else {
            continue;
        };
        if seq == entry.last_seq && entry.parent_surface == parent_surf {
            continue;
        }

        let Some(pix_len) = pixel_byte_len(w, h) else {
            continue;
        };
        if OVERLAY_HEADER_SIZE + pix_len > entry.mapped_len.get() {
            continue;
        }

        // Ambil snapshot piksel konsisten di bawah seqlock sebelum memanggil `wl_shm`.
        let mut consistent = false;
        if vis {
            state.overlay_ipc.pixel_scratch.resize(pix_len, 0);
            for _ in 0..3 {
                // SAFETY: `OVERLAY_HEADER_SIZE + pix_len <= entry.mapped_len`.
                unsafe {
                    let base = entry.mapping.as_ptr();
                    let hdr = &*base.cast::<OverlayShmHeader>();
                    let s1 = hdr.seq.load(Ordering::Acquire);
                    if (s1 & 1) != 0 || hdr.generation.load(Ordering::Acquire) != generation {
                        continue;
                    }
                    fence(Ordering::Acquire);
                    core::ptr::copy_nonoverlapping(
                        base.add(OVERLAY_HEADER_SIZE),
                        state.overlay_ipc.pixel_scratch.as_mut_ptr(),
                        pix_len,
                    );
                    fence(Ordering::Acquire);
                    let s2 = hdr.seq.load(Ordering::Acquire);
                    if s1 == s2 && hdr.generation.load(Ordering::Acquire) == generation {
                        consistent = true;
                        break;
                    }
                }
            }
            if !consistent {
                continue;
            }
        }

        let mut need_focus_clear = false;
        if let Some(entry) = state.overlay_ipc.consumed.get_mut(&key) {
            entry.last_seq = seq;
            entry.last_gen = generation;
            entry.child_pid = pid;
            entry.z_depth = z;
            let pos_changed = entry.x != x || entry.y != y;
            entry.x = x;
            entry.y = y;
            entry.width = w;
            entry.height = h;
            let was_vis = entry.visible;
            entry.visible = vis;

            if !vis {
                if was_vis {
                    if let Some(wl_win) = entry.native_win.as_mut()
                        && let Some(conn) = state.wayland.as_ref()
                    {
                        conn.unmap_window_shm(wl_win, commit_parent);
                    }
                    need_focus_clear = true;
                }
            } else {
                let need_create = entry.native_win.is_none() || entry.parent_surface != parent_surf;
                if need_create {
                    destroy_consumer_wl_win(state.wayland.as_mut(), entry);
                    if let Some(conn) = state.wayland.as_mut()
                        && let Ok(wl_win) = conn.create_subsurface_window(
                            parent_surf,
                            parent_scale,
                            x,
                            y,
                            i32::try_from(w).unwrap_or(1),
                            i32::try_from(h).unwrap_or(1),
                            commit_parent,
                        )
                    {
                        entry.native_win = Some(wl_win);
                        entry.parent_surface = parent_surf;
                    }
                } else if pos_changed
                    && let Some(wl_win) = entry.native_win.as_ref()
                    && let Some(conn) = state.wayland.as_ref()
                {
                    conn.set_subsurface_position(wl_win, x, y, commit_parent);
                }
                if let Some(wl_win) = entry.native_win.as_mut()
                    && let Some(conn) = state.wayland.as_ref()
                {
                    let _ = conn.present_window_shm(
                        wl_win,
                        i32::try_from(w).unwrap_or(1),
                        i32::try_from(h).unwrap_or(1),
                        &state.overlay_ipc.pixel_scratch,
                    );
                }
            }
        }
        if need_focus_clear {
            if state.overlay_ipc.focused_overlay == Some(key) {
                state.overlay_ipc.focused_overlay = None;
            }
            if state.overlay_ipc.captured_overlay == Some(key) {
                state.overlay_ipc.captured_overlay = None;
            }
        }
    }

    // 3) Jaga urutan tumpukan `wl_subsurface` (`z_depth`, `child_hwnd`) hanya saat berubah.
    let mut stack: Vec<(u64, u64, u32)> = state
        .overlay_ipc
        .consumed
        .values()
        .filter(|c| c.visible && c.native_win.is_some())
        .map(|c| (c.owner_hwnd, c.child_hwnd, c.z_depth))
        .collect();
    stack.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)).then_with(|| a.1.cmp(&b.1)));
    if stack != state.overlay_ipc.last_stack_sig {
        state.overlay_ipc.last_stack_sig = stack.clone();
        let mut last_surf_by_owner: HashMap<u64, *mut u8> = HashMap::new();
        for (owner_hwnd, child_hwnd, _) in stack {
            let Some(entry) = state.overlay_ipc.consumed.get(&(owner_hwnd, child_hwnd)) else {
                continue;
            };
            let Some(wl_win) = entry.native_win.as_ref() else {
                continue;
            };
            let commit_parent = !state.vulkan_hwnds.contains(&owner_hwnd);
            let below = last_surf_by_owner
                .get(&owner_hwnd)
                .copied()
                .unwrap_or(entry.parent_surface);
            if !below.is_null()
                && let Some(conn) = state.wayland.as_ref()
            {
                conn.place_subsurface_above(wl_win, below, commit_parent);
            }
            last_surf_by_owner.insert(owner_hwnd, wl_win.surface);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_consumer_checked_pixel_indexing_handles_truncated_buffer() {
        let mapped_len = OVERLAY_HEADER_SIZE + 10 * 10 * 4;
        // Happy path: (2, 3) pada overlay 10x10 di origin (100, 50).
        assert_eq!(
            checked_overlay_alpha_offset(10, 10, 100, 50, 102, 53, mapped_len),
            Some(OVERLAY_HEADER_SIZE + (3 * 10 + 2) * 4 + 3)
        );
        // Out-of-rect / ukuran nol.
        assert_eq!(checked_overlay_alpha_offset(0, 10, 0, 0, 0, 0, mapped_len), None);
        assert_eq!(checked_overlay_alpha_offset(10, 10, 100, 50, 99, 50, mapped_len), None);
        assert_eq!(checked_overlay_alpha_offset(10, 10, 100, 50, 110, 50, mapped_len), None);
        // Buffer SHM terpotong (koordinat (9, 9) di dalam rect 10x10 pada origin (100, 50), tapi melewati `mapped_len`).
        assert_eq!(
            checked_overlay_alpha_offset(10, 10, 100, 50, 109, 59, OVERLAY_HEADER_SIZE + 16),
            None
        );
        // Koordinat ekstrem / overflow perkalian width * height tidak panic dan mengembalikan None.
        assert_eq!(
            checked_overlay_alpha_offset(
                u32::MAX,
                u32::MAX,
                i32::MIN,
                i32::MIN,
                i32::MAX,
                i32::MAX,
                usize::MAX
            ),
            None
        );
    }
}

