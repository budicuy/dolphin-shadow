// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem scrollbar Win32 (`SetScrollInfo`, `GetScrollInfo`, `SetScrollPos`, `GetScrollPos`, `ShowScrollBar`, dll.) selaras Wine `win32u/scroll.c`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const SIF_RANGE: u32 = 0x0001;
const SIF_PAGE: u32 = 0x0002;
const SIF_POS: u32 = 0x0004;
const SIF_TRACKPOS: u32 = 0x0010;

/// ScrollInfoLayout - Layout ABI Win64 `SCROLLINFO` (28 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ScrollInfoLayout {
    pub(super) cb_size: u32,
    pub(super) f_mask: u32,
    pub(super) n_min: i32,
    pub(super) n_max: i32,
    pub(super) n_page: u32,
    pub(super) n_pos: i32,
    pub(super) n_track_pos: i32,
}

const _: () = assert!(core::mem::size_of::<ScrollInfoLayout>() == 28);
const _: () = assert!(core::mem::offset_of!(ScrollInfoLayout, n_min) == 8);
const _: () = assert!(core::mem::offset_of!(ScrollInfoLayout, n_track_pos) == 24);

#[derive(Clone, Copy, Debug, Default)]
struct ScrollBarState {
    min: i32,
    max: i32,
    page: u32,
    pos: i32,
    track_pos: i32,
    visible: bool,
    disabled_flags: u32,
}

impl ScrollBarState {
    fn clamp_pos(&mut self) {
        let max_pos = if self.page > 0 {
            self.max.saturating_sub(i32::try_from(self.page - 1).unwrap_or(0)).max(self.min)
        } else {
            self.max.max(self.min)
        };
        self.pos = self.pos.clamp(self.min, max_pos);
    }
}

fn scroll_table() -> &'static Mutex<HashMap<(u64, i32), ScrollBarState>> {
    static TABLE: OnceLock<Mutex<HashMap<(u64, i32), ScrollBarState>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn cleanup_scroll_state(hwnd: u64) {
    let mut g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
    g.remove(&(hwnd, 0));
    g.remove(&(hwnd, 1));
    g.remove(&(hwnd, 2));
}

pub(super) extern "win64" fn user32_set_scroll_info(
    hwnd: u64,
    n_bar: i32,
    lpsi: *const ScrollInfoLayout,
    _redraw: i32,
) -> i32 {
    if hwnd == 0 || lpsi.is_null() {
        return 0;
    }
    // SAFETY: `lpsi` non-null readable 28 byte (`SCROLLINFO`).
    let si = unsafe { lpsi.read_unaligned() };
    if si.cb_size < 28 {
        return 0;
    }
    let mut g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
    let st = g.entry((hwnd, n_bar)).or_default();
    if (si.f_mask & SIF_RANGE) != 0 {
        st.min = si.n_min;
        st.max = si.n_max;
    }
    if (si.f_mask & SIF_PAGE) != 0 {
        st.page = si.n_page;
    }
    if (si.f_mask & SIF_POS) != 0 {
        st.pos = si.n_pos;
    }
    st.clamp_pos();
    st.track_pos = st.pos;
    st.pos
}

pub(super) extern "win64" fn user32_get_scroll_info(
    hwnd: u64,
    n_bar: i32,
    lpsi: *mut ScrollInfoLayout,
) -> i32 {
    if hwnd == 0 || lpsi.is_null() {
        return 0;
    }
    // SAFETY: `lpsi` non-null readable/writable 28 byte (`SCROLLINFO`).
    let mut si = unsafe { lpsi.read_unaligned() };
    if si.cb_size < 28 {
        return 0;
    }
    let st = {
        let g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
        g.get(&(hwnd, n_bar)).copied().unwrap_or_default()
    };
    if (si.f_mask & SIF_RANGE) != 0 {
        si.n_min = st.min;
        si.n_max = st.max;
    }
    if (si.f_mask & SIF_PAGE) != 0 {
        si.n_page = st.page;
    }
    if (si.f_mask & SIF_POS) != 0 {
        si.n_pos = st.pos;
    }
    if (si.f_mask & SIF_TRACKPOS) != 0 {
        si.n_track_pos = st.track_pos;
    }
    // SAFETY: `lpsi` non-null writable 28 byte.
    unsafe { lpsi.write_unaligned(si) };
    1
}

pub(super) extern "win64" fn user32_set_scroll_pos(
    hwnd: u64,
    n_bar: i32,
    n_pos: i32,
    _redraw: i32,
) -> i32 {
    if hwnd == 0 {
        return 0;
    }
    let mut g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
    let st = g.entry((hwnd, n_bar)).or_default();
    let old = st.pos;
    st.pos = n_pos;
    st.clamp_pos();
    st.track_pos = st.pos;
    old
}

pub(super) extern "win64" fn user32_get_scroll_pos(hwnd: u64, n_bar: i32) -> i32 {
    if hwnd == 0 {
        return 0;
    }
    let g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
    g.get(&(hwnd, n_bar)).map_or(0, |st| st.pos)
}

pub(super) extern "win64" fn user32_set_scroll_range(
    hwnd: u64,
    n_bar: i32,
    n_min: i32,
    n_max: i32,
    _redraw: i32,
) -> i32 {
    if hwnd == 0 {
        return 0;
    }
    let mut g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
    let st = g.entry((hwnd, n_bar)).or_default();
    st.min = n_min;
    st.max = n_max;
    st.clamp_pos();
    1
}

pub(super) extern "win64" fn user32_get_scroll_range(
    hwnd: u64,
    n_bar: i32,
    lp_min: *mut i32,
    lp_max: *mut i32,
) -> i32 {
    if hwnd == 0 {
        return 0;
    }
    let st = {
        let g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
        g.get(&(hwnd, n_bar)).copied().unwrap_or_default()
    };
    if !lp_min.is_null() {
        // SAFETY: `lp_min` writable 4 byte.
        unsafe { lp_min.write_unaligned(st.min) };
    }
    if !lp_max.is_null() {
        // SAFETY: `lp_max` writable 4 byte.
        unsafe { lp_max.write_unaligned(st.max) };
    }
    1
}

pub(super) extern "win64" fn user32_show_scroll_bar(hwnd: u64, w_bar: i32, b_show: i32) -> i32 {
    if hwnd == 0 {
        return 0;
    }
    let mut g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
    let vis = b_show != 0;
    if w_bar == 3 {
        // SB_BOTH
        g.entry((hwnd, 0)).or_default().visible = vis;
        g.entry((hwnd, 1)).or_default().visible = vis;
    } else {
        g.entry((hwnd, w_bar)).or_default().visible = vis;
    }
    1
}

pub(super) extern "win64" fn user32_enable_scroll_bar(
    hwnd: u64,
    w_sb_flags: u32,
    w_arrows: u32,
) -> i32 {
    if hwnd == 0 {
        return 0;
    }
    let mut g = scroll_table().lock().unwrap_or_else(|e| e.into_inner());
    let bar = i32::try_from(w_sb_flags).unwrap_or(0);
    if bar == 3 {
        g.entry((hwnd, 0)).or_default().disabled_flags = w_arrows;
        g.entry((hwnd, 1)).or_default().disabled_flags = w_arrows;
    } else {
        g.entry((hwnd, bar)).or_default().disabled_flags = w_arrows;
    }
    1
}
