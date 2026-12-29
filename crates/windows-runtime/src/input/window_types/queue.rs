// Copyright (c) budicuy by dolphin developer 2026
//! Antrean pesan Win32, delta raw mouse, dan tabel status tombol keyboard.

use smallvec::SmallVec;

use super::{MsgLayout, PM_REMOVE, WM_INPUT, WM_MOUSEMOVE};

/// RawMouseEvent - Satu event delta perpindahan mouse relatif dari Wayland.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawMouseEvent {
    /// Delta horizontal relatif (unit logis pixel).
    pub dx: i32,
    /// Delta vertikal relatif (unit logis pixel).
    pub dy: i32,
    /// Timestamp event compositor (ms).
    pub time_ms: u32,
}

/// RawMouseQueue - Antrean FIFO inline-first untuk event `WM_INPUT` mouse relatif.
#[derive(Clone, Debug, Default)]
pub struct RawMouseQueue {
    items: SmallVec<[RawMouseEvent; 64]>,
}

impl RawMouseQueue {
    /// new - Membuat antrean raw mouse kosong tanpa alokasi heap hingga 64 event.
    pub fn new() -> Self {
        Self {
            items: SmallVec::new(),
        }
    }

    /// push - Menambahkan satu delta relatif ke ekor antrean.
    pub fn push(&mut self, event: RawMouseEvent) {
        self.items.push(event);
    }

    /// pop_front - Mengambil satu event delta terlama jika ada.
    pub fn pop_front(&mut self) -> Option<RawMouseEvent> {
        if self.items.is_empty() {
            None
        } else {
            Some(self.items.remove(0))
        }
    }

    /// is_empty - `true` jika tidak ada delta menunggu.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// drain_accumulated - Mengosongkan antrean dan menjumlahkan seluruh `(dx, dy)` dengan saturasi `i32`.
    pub fn drain_accumulated(&mut self) -> Option<(i32, i32)> {
        if self.items.is_empty() {
            return None;
        }
        let mut total_dx = 0i32;
        let mut total_dy = 0i32;
        for ev in self.items.drain(..) {
            total_dx = total_dx.saturating_add(ev.dx);
            total_dy = total_dy.saturating_add(ev.dy);
        }
        Some((total_dx, total_dy))
    }
}


/// MessageQueue - Antrean pesan FIFO inline-first per thread (`SmallVec<[MsgLayout; 64]>`).
#[derive(Clone, Debug, Default)]
pub struct MessageQueue {
    items: SmallVec<[MsgLayout; 64]>,
}

impl MessageQueue {
    /// new - Membuat antrean pesan kosong (tanpa alokasi heap hingga 64 pesan).
    pub fn new() -> Self {
        Self {
            items: SmallVec::new(),
        }
    }

    /// push - Menambahkan satu pesan ke ekor antrean.
    pub fn push(&mut self, msg: MsgLayout) {
        self.items.push(msg);
    }

    /// push_or_coalesce_mousemove - Menggabungkan `WM_MOUSEMOVE` di ekor bila `(hwnd, w_param)` identik
    /// sambil melompati hanya `WM_INPUT` yang terselip, tanpa pernah melompati batas pesan
    /// tombol, roda, atau keyboard.
    pub fn push_or_coalesce_mousemove(&mut self, msg: MsgLayout) {
        if msg.message == WM_MOUSEMOVE {
            for item in self.items.iter_mut().rev() {
                if item.message == WM_INPUT {
                    continue;
                }
                if item.message == WM_MOUSEMOVE
                    && item.hwnd == msg.hwnd
                    && item.w_param == msg.w_param
                {
                    item.l_param = msg.l_param;
                    item.time = msg.time;
                    item.pt = msg.pt;
                    return;
                }
                break;
            }
        }
        self.items.push(msg);
    }

    /// len - Jumlah pesan yang sedang menunggu di antrean.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// is_empty - `true` jika tidak ada pesan menunggu.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// peek - Mencari pesan pertama yang cocok dengan filter `(hwnd, msg_min, msg_max)`.
    pub fn peek(
        &mut self,
        hwnd_filter: u64,
        msg_min: u32,
        msg_max: u32,
        remove_flags: u32,
    ) -> Option<MsgLayout> {
        let pos = self.items.iter().position(|msg| {
            let hwnd_ok = hwnd_filter == 0 || msg.hwnd == hwnd_filter;
            let range_ok = (msg_min == 0 && msg_max == 0)
                || (msg.message >= msg_min && msg.message <= msg_max);
            hwnd_ok && range_ok
        })?;
        if (remove_flags & PM_REMOVE) != 0 {
            Some(self.items.remove(pos))
        } else {
            self.items.get(pos).copied()
        }
    }
}

/// KeyStateTable - Pelacak status tekan dan toggle 256 tombol virtual-key Win32.
#[derive(Clone, Debug)]
pub struct KeyStateTable {
    down: [bool; 256],
    toggled: [bool; 256],
}

impl Default for KeyStateTable {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyStateTable {
    /// new - Membuat tabel status tombol dengan seluruh tombol dilepas.
    pub const fn new() -> Self {
        Self {
            down: [false; 256],
            toggled: [false; 256],
        }
    }

    /// set_key - Memperbarui status tekan untuk virtual-key `vk` (`0..256`).
    pub fn set_key(&mut self, vk: u8, pressed: bool) {
        let idx = usize::from(vk);
        if pressed && !self.down[idx] {
            self.toggled[idx] = !self.toggled[idx];
        }
        self.down[idx] = pressed;
    }

    /// async_key_state - Nilai kembalian `GetAsyncKeyState(vk)`.
    pub fn async_key_state(&self, vk: u8) -> i16 {
        let idx = usize::from(vk);
        if self.down[idx] {
            // Bit 15 = sedang ditekan, bit 0 = ditekan sejak query terakhir.
            i16::from_ne_bytes(0x8001u16.to_ne_bytes())
        } else {
            0
        }
    }

    /// key_state - Nilai kembalian `GetKeyState(vk)`.
    pub fn key_state(&self, vk: u8) -> i16 {
        let idx = usize::from(vk);
        let mut bits = 0u16;
        if self.down[idx] {
            bits |= 0x8000;
        }
        if self.toggled[idx] {
            bits |= 0x0001;
        }
        i16::from_ne_bytes(bits.to_ne_bytes())
    }
}

