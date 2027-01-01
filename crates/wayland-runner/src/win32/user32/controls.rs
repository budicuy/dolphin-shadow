// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi kontrol Win32 bawaan (`Button`, `Edit`, `Static`), `FillRect`, `DrawTextW`, dan `UpdateLayeredWindow`.

use super::*;
use windows_runtime::input::window_types::{PointLayout, RectLayout, WindowHandle};

use crate::win32::gdi32::canvas;

const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const WM_SETFONT: u32 = 0x0030;
const WM_GETFONT: u32 = 0x0031;
const WM_DRAWITEM: u32 = 0x002B;
const WM_COMMAND: u32 = 0x0111;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORBTN: u32 = 0x0135;
const WM_CTLCOLORSTATIC: u32 = 0x0138;

const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const BM_GETSTATE: u32 = 0x00F2;
const BM_SETSTATE: u32 = 0x00F3;
const BM_CLICK: u32 = 0x00F5;

const EM_GETSEL: u32 = 0x00B0;
const EM_SETSEL: u32 = 0x00B1;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_LIMITTEXT: u32 = 0x00C5;
const EM_SETPASSWORDCHAR: u32 = 0x00CC;
const EM_GETPASSWORDCHAR: u32 = 0x00D2;

const EN_SETFOCUS: u64 = 0x0100;
const EN_KILLFOCUS: u64 = 0x0200;
const EN_CHANGE: u64 = 0x0300;
const BS_OWNERDRAW: u32 = 0x000B;
const ES_PASSWORD: u32 = 0x0020;
const SS_NOTIFY: u32 = 0x0100;

#[repr(C)]
struct DrawItemStructLayout {
    ctl_type: u32,
    ctl_id: u32,
    item_id: u32,
    item_action: u32,
    item_state: u32,
    _pad0: u32,
    hwnd_item: u64,
    hdc: u64,
    rc_item: RectLayout,
    item_data: u64,
}
const _: () = assert!(core::mem::size_of::<DrawItemStructLayout>() == 64);

pub(super) fn handle_common_window_msg(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> Option<i64> {
    match msg {
        WM_SETTEXT => {
            let ptr = core::ptr::with_exposed_provenance::<u16>(
                usize::try_from(l_param.cast_unsigned()).unwrap_or(0),
            );
            let units = if ptr.is_null() {
                Vec::new()
            } else {
                read_wide_cstr(ptr, 4096).to_vec()
            };
            {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.entry(hwnd).or_default().text = units;
                g.mark_needs_paint(hwnd);
            }
            Some(1)
        }
        WM_GETTEXT => {
            let max_chars = usize::try_from(w_param).unwrap_or(0);
            let dst = core::ptr::with_exposed_provenance_mut::<u16>(
                usize::try_from(l_param.cast_unsigned()).unwrap_or(0),
            );
            if dst.is_null() || max_chars == 0 {
                return Some(0);
            }
            let text = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta
                    .get(&hwnd)
                    .map(|m| m.text.clone())
                    .unwrap_or_default()
            };
            let copy_len = text.len().min(max_chars.saturating_sub(1));
            // SAFETY: Pemanggil `WM_GETTEXT` menjamin `dst` writable `max_chars` unit `u16`.
            unsafe {
                if copy_len > 0 {
                    core::ptr::copy_nonoverlapping(text.as_ptr(), dst, copy_len);
                }
                dst.add(copy_len).write_unaligned(0);
            }
            Some(i64::try_from(copy_len).unwrap_or(0))
        }
        WM_GETTEXTLENGTH => {
            let len = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.get(&hwnd).map_or(0, |m| m.text.len())
            };
            Some(i64::try_from(len).unwrap_or(0))
        }
        WM_SETFONT => {
            {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.entry(hwnd).or_default().font = w_param;
                if (l_param & 1) != 0 {
                    g.mark_needs_paint(hwnd);
                }
            }
            Some(0)
        }
        WM_GETFONT => {
            let font = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.get(&hwnd).map_or(0, |m| m.font)
            };
            Some(i64::from_ne_bytes(font.to_ne_bytes()))
        }
        _ => None,
    }
}

fn send_parent_command(hwnd: u64, notify_code: u64) {
    let (parent, ctrl_id) = {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        g.window_meta
            .get(&hwnd)
            .map_or((0, 0), |m| (m.parent, m.ctrl_id))
    };
    if parent != 0 {
        let wp = (notify_code << 16) | (ctrl_id & 0xFFFF);
        let lp = i64::from_ne_bytes(hwnd.to_ne_bytes());
        let _ = user32_send_message_w(parent, WM_COMMAND, wp, lp);
    }
}

pub(super) extern "win64" fn button_wnd_proc(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i64 {
    match msg {
        BM_GETCHECK => {
            let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            i64::from(g.window_meta.get(&hwnd).map_or(0, |m| m.check_state))
        }
        BM_SETCHECK => {
            let st = u32::try_from(w_param & 3).unwrap_or(0);
            {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.entry(hwnd).or_default().check_state = st;
                g.mark_needs_paint(hwnd);
            }
            0
        }
        BM_GETSTATE => {
            let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let m = g.window_meta.get(&hwnd);
            let mut st = m.map_or(0i64, |m| i64::from(m.check_state));
            if m.is_some_and(|m| m.is_pressed) {
                st |= 0x0004; // BST_PUSHED
            }
            if g.focus_hwnd == hwnd {
                st |= 0x0008; // BST_FOCUS
            }
            st
        }
        BM_SETSTATE => {
            {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.entry(hwnd).or_default().is_pressed = w_param != 0;
                g.mark_needs_paint(hwnd);
            }
            0
        }
        BM_CLICK => {
            send_parent_command(hwnd, 0);
            0
        }
        0x0201 /* WM_LBUTTONDOWN */ => {
            let disabled = state_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .registry
                .get(WindowHandle(hwnd))
                .is_some_and(|r| (r.style & WS_DISABLED) != 0);
            if disabled {
                return 0;
            }
            let _ = user32_set_focus(hwnd);
            let _ = user32_set_capture(hwnd);
            {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.entry(hwnd).or_default().is_pressed = true;
                g.mark_needs_paint(hwnd);
            }
            0
        }
        0x0202 /* WM_LBUTTONUP */ => {
            let _ = user32_release_capture();
            let (was_pressed, style) = {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                let style = g.registry.get(WindowHandle(hwnd)).map_or(0, |r| r.style);
                let meta = g.window_meta.entry(hwnd).or_default();
                let wp = meta.is_pressed && (style & WS_DISABLED) == 0;
                meta.is_pressed = false;
                let btn_type = style & 0x0F;
                if wp && matches!(btn_type, 2 | 3 | 5 | 6) {
                    meta.check_state = u32::from(meta.check_state == 0);
                }
                g.mark_needs_paint(hwnd);
                (wp, style)
            };
            let _ = style;
            if was_pressed {
                send_parent_command(hwnd, 0);
            }
            0
        }
        WM_PAINT => {
            let mut ps = PaintStructLayout::default();
            let hdc = user32_begin_paint(hwnd, &mut ps);
            let (style, rect, parent, ctrl_id, text_str, check_state, is_pressed, is_focused, font) = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                let rec = g.registry.get(WindowHandle(hwnd));
                let style = rec.map_or(0, |r| r.style);
                let rect = rec.map_or_else(RectLayout::default, |r| r.client_rect);
                let meta = g.window_meta.get(&hwnd);
                let parent = meta.map_or(0, |m| m.parent);
                let ctrl_id = meta.map_or(0, |m| m.ctrl_id);
                let text_str = meta
                    .map(|m| String::from_utf16_lossy(&m.text))
                    .unwrap_or_default();
                let check_state = meta.map_or(0, |m| m.check_state);
                let is_pressed = meta.is_some_and(|m| m.is_pressed);
                let font = meta.map_or(0, |m| m.font);
                (style, rect, parent, ctrl_id, text_str, check_state, is_pressed, g.focus_hwnd == hwnd, font)
            };
            if font != 0 {
                let _ = canvas::select_object(hdc, font);
            }
            let btn_type = style & 0x0F;
            if btn_type == BS_OWNERDRAW && parent != 0 {
                let mut item_state = 0u32;
                if is_pressed {
                    item_state |= 0x0001; // ODS_SELECTED
                }
                if (style & WS_DISABLED) != 0 {
                    item_state |= 0x0004; // ODS_DISABLED
                }
                if is_focused {
                    item_state |= 0x0010; // ODS_FOCUS
                }
                let dis = DrawItemStructLayout {
                    ctl_type: 4, // ODT_BUTTON
                    ctl_id: u32::try_from(ctrl_id & 0xFFFF_FFFF).unwrap_or(0),
                    item_id: 0,
                    item_action: 1, // ODA_DRAWENTIRE
                    item_state,
                    _pad0: 0,
                    hwnd_item: hwnd,
                    hdc,
                    rc_item: rect,
                    item_data: 0,
                };
                let dis_lp = i64::from_ne_bytes(
                    u64::try_from(core::ptr::from_ref(&dis).addr())
                        .unwrap_or(0)
                        .to_ne_bytes(),
                );
                let _ = user32_send_message_w(parent, WM_DRAWITEM, ctrl_id, dis_lp);
            } else {
                if parent != 0 {
                    let _ = user32_send_message_w(
                        parent,
                        WM_CTLCOLORBTN,
                        hdc,
                        i64::from_ne_bytes(hwnd.to_ne_bytes()),
                    );
                }
                let w = rect.right.saturating_sub(rect.left);
                let h = rect.bottom.saturating_sub(rect.top);
                if matches!(btn_type, 2 | 3 | 5 | 6 | 4 | 9) {
                    // Checkbox / radio
                    let box_sz = 14.min(h.max(8));
                    let by = (h - box_sz) / 2;
                    let _ = canvas::with_dc_target(hdc, |t, _| {
                        t.fill_rect(2, by, box_sz, box_sz, [255, 255, 255, 255]);
                        t.stroke_rect(2, by, box_sz, box_sz, 1, [120, 120, 120, 255]);
                        if check_state != 0 {
                            t.fill_rect(5, by + 3, (box_sz - 6).max(2), (box_sz - 6).max(2), [215, 120, 0, 255]);
                        }
                    });
                    if !text_str.is_empty() {
                        let _ = canvas::set_dc_bk_mode(hdc, 1);
                        let _ = canvas::gdi_draw_text_w_impl(hdc, &text_str, box_sz + 8, 0, w, h, 0x24);
                    }
                } else {
                    let bg = if is_pressed {
                        [210, 210, 210, 255]
                    } else {
                        [235, 235, 235, 255]
                    };
                    let _ = canvas::with_dc_target(hdc, |t, _| {
                        t.fill_rect(0, 0, w, h, bg);
                        t.stroke_rect(0, 0, w, h, 1, [160, 160, 160, 255]);
                    });
                    if !text_str.is_empty() {
                        let _ = canvas::set_dc_bk_mode(hdc, 1);
                        let _ = canvas::gdi_draw_text_w_impl(hdc, &text_str, 0, 0, w, h, 0x25);
                    }
                }
            }
            let _ = user32_end_paint(hwnd, &ps);
            0
        }
        _ => user32_def_window_proc_w(hwnd, msg, w_param, l_param),
    }
}

pub(super) extern "win64" fn edit_wnd_proc(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i64 {
    match msg {
        EM_SETPASSWORDCHAR => {
            let ch = u16::try_from(w_param & 0xFFFF).unwrap_or(0);
            {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.entry(hwnd).or_default().password_char = ch;
                g.mark_needs_paint(hwnd);
            }
            0
        }
        EM_GETPASSWORDCHAR => {
            let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let style = g.registry.get(WindowHandle(hwnd)).map_or(0, |r| r.style);
            let ch = g.window_meta.get(&hwnd).map_or(0, |m| m.password_char);
            if ch != 0 {
                i64::from(ch)
            } else if (style & ES_PASSWORD) != 0 {
                i64::from(b'*')
            } else {
                0
            }
        }
        EM_GETSEL => {
            let len = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.window_meta.get(&hwnd).map_or(0u32, |m| u32::try_from(m.text.len()).unwrap_or(0))
            };
            i64::from((len << 16) | (len & 0xFFFF))
        }
        EM_SETSEL | EM_LIMITTEXT => 0,
        EM_REPLACESEL => {
            let ptr = core::ptr::with_exposed_provenance::<u16>(
                usize::try_from(l_param.cast_unsigned()).unwrap_or(0),
            );
            if !ptr.is_null() {
                let add = read_wide_cstr(ptr, 4096);
                {
                    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                    g.window_meta.entry(hwnd).or_default().text.extend_from_slice(&add);
                    g.mark_needs_paint(hwnd);
                }
                send_parent_command(hwnd, EN_CHANGE);
            }
            0
        }
        0x0007 /* WM_SETFOCUS */ => {
            send_parent_command(hwnd, EN_SETFOCUS);
            state_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .mark_needs_paint(hwnd);
            0
        }
        0x0008 /* WM_KILLFOCUS */ => {
            send_parent_command(hwnd, EN_KILLFOCUS);
            state_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .mark_needs_paint(hwnd);
            0
        }
        0x0201 /* WM_LBUTTONDOWN */ => {
            let prev = user32_set_focus(hwnd);
            {
                let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.mark_needs_paint(hwnd);
                if prev != 0 && prev != hwnd {
                    g.mark_needs_paint(prev);
                }
            }
            0
        }
        0x0100 /* WM_KEYDOWN */ => {
            let vk = u32::try_from(w_param & 0xFFFF).unwrap_or(0);
            if vk == 0x09 /* VK_TAB */ {
                let next_edit = {
                    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                    let parent = g.window_meta.get(&hwnd).map_or(0, |m| m.parent);
                    let mut edits = Vec::new();
                    for &ch in &g.child_hwnds {
                        if g.window_meta.get(&ch).is_some_and(|m| m.parent == parent)
                            && let Some(rec) = g.registry.get(WindowHandle(ch))
                            && (rec.style & WS_VISIBLE) != 0
                            && wide_to_utf8_string(&rec.class_name).eq_ignore_ascii_case("edit")
                        {
                            edits.push(ch);
                        }
                    }
                    edits
                        .iter()
                        .position(|&h| h == hwnd)
                        .and_then(|idx| edits.get((idx + 1) % edits.len().max(1)).copied())
                };
                if let Some(ne) = next_edit && ne != hwnd {
                    let _ = user32_set_focus(ne);
                    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                    g.mark_needs_paint(hwnd);
                    g.mark_needs_paint(ne);
                }
            }
            0
        }
        0x0102 /* WM_CHAR */ => {
            let ch = u16::try_from(w_param & 0xFFFF).unwrap_or(0);
            let mut changed = false;
            match ch {
                0x08 => {
                    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                    let meta = g.window_meta.entry(hwnd).or_default();
                    if meta.text.pop().is_some() {
                        changed = true;
                        g.mark_needs_paint(hwnd);
                    }
                }
                0x16 => {
                    // Ctrl+V paste from clipboard
                    let pasted = {
                        let mut cache = CLIPBOARD_STATE.lock().unwrap_or_else(|e| e.into_inner());
                        refresh_clipboard_from_ipc(&mut cache);
                        cache.text_utf8.clone()
                    };
                    if !pasted.is_empty() {
                        let clean: Vec<u16> = pasted
                            .chars()
                            .filter(|&c| c != '\r' && c != '\n')
                            .collect::<String>()
                            .encode_utf16()
                            .collect();
                        if !clean.is_empty() {
                            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                            g.window_meta.entry(hwnd).or_default().text.extend_from_slice(&clean);
                            g.mark_needs_paint(hwnd);
                            changed = true;
                        }
                    }
                }
                0x03 => {
                    // Ctrl+C copy to clipboard
                    let text = {
                        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                        g.window_meta
                            .get(&hwnd)
                            .map(|m| String::from_utf16_lossy(&m.text))
                            .unwrap_or_default()
                    };
                    if !text.is_empty() {
                        store_shared_clipboard_utf8(&text);
                    }
                }
                c if c >= 0x20 => {
                    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                    g.window_meta.entry(hwnd).or_default().text.push(c);
                    g.mark_needs_paint(hwnd);
                    changed = true;
                }
                _ => {}
            }
            if changed {
                send_parent_command(hwnd, EN_CHANGE);
            }
            0
        }
        WM_PAINT => {
            let mut ps = PaintStructLayout::default();
            let hdc = user32_begin_paint(hwnd, &mut ps);
            let (style, rect, parent, text_u16, pwd_ch, is_focused, font) = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                let rec = g.registry.get(WindowHandle(hwnd));
                let style = rec.map_or(0, |r| r.style);
                let rect = rec.map_or_else(RectLayout::default, |r| r.client_rect);
                let meta = g.window_meta.get(&hwnd);
                let parent = meta.map_or(0, |m| m.parent);
                let text_u16 = meta.map(|m| m.text.clone()).unwrap_or_default();
                let pwd_ch = meta.map_or(0, |m| m.password_char);
                let font = meta.map_or(0, |m| m.font);
                (style, rect, parent, text_u16, pwd_ch, g.focus_hwnd == hwnd, font)
            };
            if font != 0 {
                let _ = canvas::select_object(hdc, font);
            }
            let hbr = if parent != 0 {
                let raw = user32_send_message_w(
                    parent,
                    WM_CTLCOLOREDIT,
                    hdc,
                    i64::from_ne_bytes(hwnd.to_ne_bytes()),
                );
                raw.cast_unsigned()
            } else {
                0
            };
            let w = rect.right.saturating_sub(rect.left);
            let h = rect.bottom.saturating_sub(rect.top);
            if hbr != 0 {
                let _ = canvas::gdi_fill_rect_impl(hdc, 0, 0, w, h, hbr);
            } else {
                let _ = canvas::with_dc_target(hdc, |t, _| {
                    t.fill_rect(0, 0, w, h, [255, 255, 255, 255]);
                });
            }
            let mask = if pwd_ch != 0 {
                Some(char::from_u32(u32::from(pwd_ch)).unwrap_or('*'))
            } else if (style & ES_PASSWORD) != 0 {
                Some('*')
            } else {
                None
            };
            let shown = if let Some(mc) = mask {
                core::iter::repeat_n(mc, text_u16.len()).collect::<String>()
            } else {
                String::from_utf16_lossy(&text_u16)
            };
            let _ = canvas::set_dc_bk_mode(hdc, 1);
            let (tw, _th) = if !shown.is_empty() {
                let _ = canvas::gdi_draw_text_w_impl(hdc, &shown, 4, 0, w - 4, h, 0x24);
                canvas::gdi_get_text_extent_w_impl(hdc, &shown)
            } else {
                (0, 16)
            };
            if is_focused {
                let cx = (4 + tw + 1).min((w - 2).max(2));
                let _ = canvas::with_dc_target(hdc, |t, _| {
                    t.fill_rect(cx, 3, 1, (h - 6).max(8), [30, 30, 30, 255]);
                });
            }
            let _ = user32_end_paint(hwnd, &ps);
            0
        }
        _ => user32_def_window_proc_w(hwnd, msg, w_param, l_param),
    }
}

pub(super) extern "win64" fn static_wnd_proc(
    hwnd: u64,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i64 {
    match msg {
        0x0202 /* WM_LBUTTONUP */ => {
            let notify = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                g.registry
                    .get(WindowHandle(hwnd))
                    .is_some_and(|r| (r.style & SS_NOTIFY) != 0)
            };
            if notify {
                send_parent_command(hwnd, 0);
            }
            0
        }
        WM_PAINT => {
            let mut ps = PaintStructLayout::default();
            let hdc = user32_begin_paint(hwnd, &mut ps);
            let (rect, parent, text_str, font) = {
                let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                let rect = g
                    .registry
                    .get(WindowHandle(hwnd))
                    .map_or_else(RectLayout::default, |r| r.client_rect);
                let meta = g.window_meta.get(&hwnd);
                let parent = meta.map_or(0, |m| m.parent);
                let text_str = meta
                    .map(|m| String::from_utf16_lossy(&m.text))
                    .unwrap_or_default();
                let font = meta.map_or(0, |m| m.font);
                (rect, parent, text_str, font)
            };
            if font != 0 {
                let _ = canvas::select_object(hdc, font);
            }
            let hbr = if parent != 0 {
                let raw = user32_send_message_w(
                    parent,
                    WM_CTLCOLORSTATIC,
                    hdc,
                    i64::from_ne_bytes(hwnd.to_ne_bytes()),
                );
                raw.cast_unsigned()
            } else {
                0
            };
            let w = rect.right.saturating_sub(rect.left);
            let h = rect.bottom.saturating_sub(rect.top);
            if hbr != 0 {
                let _ = canvas::gdi_fill_rect_impl(hdc, 0, 0, w, h, hbr);
            }
            if !text_str.is_empty() {
                let _ = canvas::set_dc_bk_mode(hdc, 1);
                let _ = canvas::gdi_draw_text_w_impl(hdc, &text_str, 0, 0, w, h, 0x24);
            }
            let _ = user32_end_paint(hwnd, &ps);
            0
        }
        _ => user32_def_window_proc_w(hwnd, msg, w_param, l_param),
    }
}

pub(super) extern "win64" fn user32_fill_rect(
    hdc: u64,
    lprc: *const RectLayout,
    hbr: u64,
) -> i32 {
    if lprc.is_null() {
        return 0;
    }
    // SAFETY: `lprc` non-null readable 16 byte (`RECT`).
    let r = unsafe { lprc.read_unaligned() };
    canvas::gdi_fill_rect_impl(hdc, r.left, r.top, r.right, r.bottom, hbr)
}

pub(super) extern "win64" fn user32_draw_text_w(
    hdc: u64,
    lpch_text: *const u16,
    cch_text: i32,
    lprc: *mut RectLayout,
    format: u32,
) -> i32 {
    if lpch_text.is_null() || lprc.is_null() {
        return 0;
    }
    let text = if cch_text < 0 {
        let u = read_wide_cstr(lpch_text, 4096);
        String::from_utf16_lossy(&u)
    } else {
        let len = usize::try_from(cch_text).unwrap_or(0).min(4096);
        // SAFETY: `lpch_text` non-null readable `cch_text` unit UTF-16LE.
        let slice = unsafe { core::slice::from_raw_parts(lpch_text, len) };
        String::from_utf16_lossy(slice)
    };
    // SAFETY: `lprc` non-null readable/writable 16 byte (`RECT`).
    let mut r = unsafe { lprc.read_unaligned() };
    let (h, new_r, new_b) =
        canvas::gdi_draw_text_w_impl(hdc, &text, r.left, r.top, r.right, r.bottom, format);
    if (format & 0x0400) != 0 {
        r.right = new_r;
        r.bottom = new_b;
        // SAFETY: `lprc` writable 16 byte (`DT_CALCRECT`).
        unsafe { lprc.write_unaligned(r) };
    }
    h
}

pub(super) extern "win64" fn user32_draw_text_ex_w(
    hdc: u64,
    lpch_text: *const u16,
    cch_text: i32,
    lprc: *mut RectLayout,
    format: u32,
    _params: *mut u8,
) -> i32 {
    user32_draw_text_w(hdc, lpch_text, cch_text, lprc, format)
}

pub(super) extern "win64" fn user32_update_layered_window(
    hwnd: u64,
    _hdc_dst: u64,
    ppt_dst: *const PointLayout,
    psize: *const PointLayout,
    hdc_src: u64,
    ppt_src: *const PointLayout,
    _cr_key: u32,
    pblend: *const u8,
    dw_flags: u32,
) -> i32 {
    const ULW_ALPHA: u32 = 0x0000_0002;
    const AC_SRC_ALPHA: u8 = 0x01;
    let (w, h) = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = g.registry.get(WindowHandle(hwnd)) else {
            return 0;
        };
        let mut x = rec.window_rect.left;
        let mut y = rec.window_rect.top;
        let mut w = rec.client_rect.right.saturating_sub(rec.client_rect.left);
        let mut h = rec.client_rect.bottom.saturating_sub(rec.client_rect.top);
        let mut changed = false;
        if !ppt_dst.is_null() {
            // SAFETY: `ppt_dst` non-null readable 8 byte (`POINT`).
            let p = unsafe { ppt_dst.read_unaligned() };
            x = p.x;
            y = p.y;
            changed = true;
        }
        if !psize.is_null() {
            // SAFETY: `psize` non-null readable 8 byte (`SIZE`).
            let sz = unsafe { psize.read_unaligned() };
            if sz.x > 0 && sz.y > 0 {
                w = sz.x;
                h = sz.y;
                changed = true;
            }
        }
        if changed {
            let native_id = rec.native_handle;
            let _ = g.registry.set_window_rect(WindowHandle(hwnd), x, y, w, h);
            if let Some(pos) = g.windows.iter().position(|(id, _)| *id == native_id) {
                let mut wl_win = g.windows.swap_remove(pos);
                if let Some(conn) = g.wayland.as_ref() {
                    conn.resize_window(&mut wl_win.1, w, h);
                }
                g.windows.push(wl_win);
            }
            sync_subsurface_position_in_state(&mut g, hwnd);
        }
        (w, h)
    };
    if hdc_src != 0 && w > 0 && h > 0 {
        let (sx, sy) = if !ppt_src.is_null() {
            // SAFETY: `ppt_src` non-null readable 8 byte (`POINT`).
            let p = unsafe { ppt_src.read_unaligned() };
            (p.x, p.y)
        } else {
            (0, 0)
        };
        let (blend_op, blend_flags, src_alpha, alpha_fmt) = if !pblend.is_null() {
            // SAFETY: `pblend` non-null readable 4 byte (`BLENDFUNCTION`).
            let b = unsafe { core::slice::from_raw_parts(pblend, 4) };
            (b[0], b[1], b[2], b[3])
        } else {
            (0, 0, 255, AC_SRC_ALPHA)
        };
        let force_opaque = (dw_flags & ULW_ALPHA) == 0 || (alpha_fmt & AC_SRC_ALPHA) == 0;
        let updated = canvas::update_layered_window_from_dc(hwnd, w, h, hdc_src, sx, sy, force_opaque);
        if std::env::var_os("WIN64_TRACE").is_some() || std::env::var_os("DS_ULW_LOG").is_some() {
            eprintln!("[ULW] hwnd={hwnd:#x} {w}x{h} hdc_src={hdc_src:#x} src=({sx},{sy}) flags={dw_flags:#x} blend=({blend_op},{blend_flags},{src_alpha},{alpha_fmt}) opaque={force_opaque} updated={updated}");
        }
        if updated {
            present_software_window(hwnd);
        }
    }
    1
}

pub(super) extern "win64" fn user32_set_layered_window_attributes(
    hwnd: u64,
    _cr_key: u32,
    _b_alpha: u8,
    _dw_flags: u32,
) -> i32 {
    if hwnd != 0 {
        state_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_needs_paint(hwnd);
    }
    1
}

pub(super) extern "win64" fn user32_set_window_text_w(hwnd: u64, text: *const u16) -> i32 {
    let lp = i64::from_ne_bytes(u64::try_from(text.addr()).unwrap_or(0).to_ne_bytes());
    let _ = user32_send_message_w(hwnd, WM_SETTEXT, 0, lp);
    1
}

pub(super) extern "win64" fn user32_set_window_text_a(hwnd: u64, text: *const u8) -> i32 {
    let s = read_ansi_lossy(text, 4096);
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    user32_set_window_text_w(hwnd, wide.as_ptr())
}

pub(super) extern "win64" fn user32_get_window_text_w(
    hwnd: u64,
    buf: *mut u16,
    max_count: i32,
) -> i32 {
    if buf.is_null() || max_count <= 0 {
        return 0;
    }
    let lp = i64::from_ne_bytes(u64::try_from(buf.addr()).unwrap_or(0).to_ne_bytes());
    let n = user32_send_message_w(
        hwnd,
        WM_GETTEXT,
        u64::try_from(max_count).unwrap_or(0),
        lp,
    );
    i32::try_from(n.max(0)).unwrap_or(0)
}

pub(super) extern "win64" fn user32_get_window_text_length_w(hwnd: u64) -> i32 {
    let n = user32_send_message_w(hwnd, WM_GETTEXTLENGTH, 0, 0);
    i32::try_from(n.max(0)).unwrap_or(0)
}

pub(super) extern "win64" fn user32_map_window_points(
    hwnd_from: u64,
    hwnd_to: u64,
    lp_points: *mut PointLayout,
    c_points: u32,
) -> i32 {
    if lp_points.is_null() || c_points == 0 {
        return 0;
    }
    let (dx, dy) = {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let (fx, fy) = if hwnd_from == 0 || hwnd_from == DESKTOP_WINDOW_HANDLE {
            (0, 0)
        } else {
            window_screen_origin(&g, hwnd_from)
        };
        let (tx, ty) = if hwnd_to == 0 || hwnd_to == DESKTOP_WINDOW_HANDLE {
            (0, 0)
        } else {
            window_screen_origin(&g, hwnd_to)
        };
        (fx.saturating_sub(tx), fy.saturating_sub(ty))
    };
    let cnt = usize::try_from(c_points).unwrap_or(0).min(1024);
    for i in 0..cnt {
        // SAFETY: Pemanggil menjamin `lp_points` writable `c_points` elemen `POINT`.
        unsafe {
            let mut pt = lp_points.add(i).read_unaligned();
            pt.x = pt.x.saturating_add(dx);
            pt.y = pt.y.saturating_add(dy);
            lp_points.add(i).write_unaligned(pt);
        }
    }
    let lo = u32::from_ne_bytes(dx.to_ne_bytes()) & 0xFFFF;
    let hi = (u32::from_ne_bytes(dy.to_ne_bytes()) & 0xFFFF) << 16;
    i32::from_ne_bytes((hi | lo).to_ne_bytes())
}

pub(super) extern "win64" fn user32_is_child(parent: u64, hwnd: u64) -> i32 {
    if parent == 0 || hwnd == 0 || parent == hwnd {
        return 0;
    }
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut cur = hwnd;
    for _ in 0..16 {
        let p = g.window_meta.get(&cur).map_or(0, |m| m.parent);
        if p == 0 || p == cur {
            return 0;
        }
        if p == parent {
            return 1;
        }
        cur = p;
    }
    0
}

pub(super) extern "win64" fn user32_set_parent(hwnd: u64, new_parent: u64) -> u64 {
    let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let old = g.window_meta.entry(hwnd).or_default().parent;
    g.window_meta.entry(hwnd).or_default().parent = new_parent;
    if new_parent != 0 && new_parent != HWND_MESSAGE {
        if !g.child_hwnds.contains(&hwnd) {
            g.child_hwnds.push(hwnd);
        }
    } else {
        g.child_hwnds.retain(|&h| h != hwnd);
    }
    old
}

pub(super) extern "win64" fn user32_get_sys_color(index: i32) -> u32 {
    match index {
        0 | 15 => 0x00F0_F0F0, // COLOR_SCROLLBAR / COLOR_BTNFACE
        5 => 0x00FF_FFFF,      // COLOR_WINDOW
        8 | 18 => 0x0000_0000, // COLOR_WINDOWTEXT / COLOR_BTNTEXT
        13 => 0x00D7_7800,     // COLOR_HIGHLIGHT
        14 => 0x00FF_FFFF,     // COLOR_HIGHLIGHTTEXT
        16 => 0x00A0_A0A0,     // COLOR_BTNSHADOW
        17 => 0x006D_6D6D,     // COLOR_GRAYTEXT
        _ => 0x00F0_F0F0,
    }
}

pub(super) extern "win64" fn user32_get_sys_color_brush(n_index: i32) -> u64 {
    if (0..=30).contains(&n_index) {
        u64::try_from(n_index + 1).unwrap_or(1)
    } else {
        0
    }
}

pub(super) extern "win64" fn user32_window_from_point(pt: PointLayout) -> u64 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let top = if g.active_hwnd != 0 {
        g.active_hwnd
    } else {
        pick_primary_hwnd(&g)
    };
    if top == 0 {
        return 0;
    }
    let (ox, oy) = window_screen_origin(&g, top);
    hit_test_window_tree(&g, top, pt.x.saturating_sub(ox), pt.y.saturating_sub(oy))
}
