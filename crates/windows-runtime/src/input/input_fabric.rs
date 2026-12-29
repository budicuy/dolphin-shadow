// Copyright (c) budicuy by dolphin developer 2026
//! Mesin state input kanonik `#![no_std]` (pointer FSM, coalescing, flag RawInput, scroll v8).

use crate::input::window_types::RectLayout;

/// Handle kursor standar default sintetis (menjaga `current_cursor != 0` di awal).
const DEFAULT_CURSOR_HANDLE: u64 = 0x0001_0001;
/// Radius maksimum (px) dua pemanggilan `SetCursorPos` berurutan agar dihitung sebagai warp titik tetap.
const WARP_RADIUS_PX: u32 = 4;
/// Jendela waktu (ms) antar pemanggilan `SetCursorPos` berurutan untuk deteksi warp.
const WARP_WINDOW_MS: u32 = 250;
/// Jumlah siklus `(gerak + warp)` yang diperlukan untuk promosi ke `Locked(CursorWarp)`.
const WARP_PROMOTE_HITS: u8 = 3;

/// PointerLockReason - Alasan mengapa pointer berada dalam mode `Locked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerLockReason {
    /// `ClipCursor` dengan lebar <= 2 px dan tinggi <= 2 px (termasuk 0x0 / 1x1).
    ClipPoint,
    /// `SetCursorPos` berulang ke titik tetap (>= 3 kali dalam 250 ms) saat kursor tersembunyi.
    CursorWarp,
    /// `IDirectInputDevice8::SetCooperativeLevel(DISCL_EXCLUSIVE)` aktif pada mouse.
    DirectInputExclusive,
}

/// PointerConstraintMode - Mode batasan pointer kanonik pada permukaan Wayland aktif.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerConstraintMode {
    /// Pointer bebas bergerak lintas batas jendela.
    Free,
    /// Pointer dibatasi di dalam `RectLayout`, tetapi gerak absolut (`wl_pointer.motion`) tetap aktif.
    Confined(RectLayout),
    /// Pointer dikunci untuk input delta relatif (`zwp_locked_pointer_v1` + `zwp_relative_pointer_v1`).
    Locked(PointerLockReason),
}

/// PointerModeMachine - Mesin state deterministik untuk mode constraint dan visibilitas kursor OS.
#[derive(Clone, Copy, Debug)]
pub struct PointerModeMachine {
    clip_rect: Option<RectLayout>,
    cursor_display_count: i32,
    current_cursor: u64,
    directinput_exclusive: bool,
    warp_locked: bool,
    last_warp_pos: Option<(i32, i32)>,
    last_warp_ms: u32,
    warp_hits: u8,
    motion_since_warp: bool,
}

impl Default for PointerModeMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl PointerModeMachine {
    /// new - Membuat mesin state pointer awal (`Free`, counter `ShowCursor = 0`, kursor terlihat).
    pub const fn new() -> Self {
        Self {
            clip_rect: None,
            cursor_display_count: 0,
            current_cursor: DEFAULT_CURSOR_HANDLE,
            directinput_exclusive: false,
            warp_locked: false,
            last_warp_pos: None,
            last_warp_ms: 0,
            warp_hits: 0,
            motion_since_warp: false,
        }
    }

    fn is_cursor_hidden(&self) -> bool {
        self.cursor_display_count < 0 || self.current_cursor == 0
    }

    fn reset_warp_tracker(&mut self) {
        self.last_warp_pos = None;
        self.last_warp_ms = 0;
        self.warp_hits = 0;
        self.motion_since_warp = false;
    }

    /// mode - Mengembalikan mode constraint pointer efektif saat ini.
    pub fn mode(&self) -> PointerConstraintMode {
        if self.directinput_exclusive {
            return PointerConstraintMode::Locked(PointerLockReason::DirectInputExclusive);
        }
        if let Some(rect) = self.clip_rect {
            let width = rect.right.saturating_sub(rect.left);
            let height = rect.bottom.saturating_sub(rect.top);
            if width <= 2 && height <= 2 {
                return PointerConstraintMode::Locked(PointerLockReason::ClipPoint);
            }
        }
        if self.warp_locked {
            return PointerConstraintMode::Locked(PointerLockReason::CursorWarp);
        }
        if let Some(rect) = self.clip_rect {
            PointerConstraintMode::Confined(rect)
        } else {
            PointerConstraintMode::Free
        }
    }

    /// active_clip_rect - Mengembalikan `clip_rect` terakhir yang diset oleh `ClipCursor`.
    pub const fn active_clip_rect(&self) -> Option<RectLayout> {
        self.clip_rect
    }

    /// should_hide_os_cursor - `true` jika kursor OS wajib disembunyikan (`ShowCursor < 0`, `SetCursor(0)`, atau `Locked`).
    pub fn should_hide_os_cursor(&self) -> bool {
        self.is_cursor_hidden() || matches!(self.mode(), PointerConstraintMode::Locked(_))
    }

    /// cursor_display_count - Nilai counter `ShowCursor` saat ini (basis Win32 = 0).
    pub const fn cursor_display_count(&self) -> i32 {
        self.cursor_display_count
    }

    /// current_cursor - Handle kursor aktif terakhir yang diset oleh `SetCursor`.
    pub const fn current_cursor(&self) -> u64 {
        self.current_cursor
    }

    /// set_clip_cursor - Memperbarui area `ClipCursor` (`None` = lepas batasan).
    pub fn set_clip_cursor(&mut self, rect: Option<RectLayout>) {
        self.clip_rect = rect;
        if rect.is_none() {
            self.warp_locked = false;
            self.reset_warp_tracker();
        }
    }

    /// show_cursor - Menerapkan semantik Win32 `ShowCursor(show)` dan mengembalikan counter baru.
    pub fn show_cursor(&mut self, show: bool) -> i32 {
        if show {
            self.cursor_display_count = self.cursor_display_count.saturating_add(1);
        } else {
            self.cursor_display_count = self.cursor_display_count.saturating_sub(1);
        }
        if !self.is_cursor_hidden() {
            self.warp_locked = false;
            self.reset_warp_tracker();
        }
        self.cursor_display_count
    }

    /// set_cursor - Menerapkan `SetCursor(hcursor)` dan mengembalikan handle sebelumnya.
    pub fn set_cursor(&mut self, hcursor: u64) -> u64 {
        let prev = self.current_cursor;
        self.current_cursor = hcursor;
        if !self.is_cursor_hidden() {
            self.warp_locked = false;
            self.reset_warp_tracker();
        }
        prev
    }

    /// set_directinput_exclusive - Mengaktifkan atau melepas mode eksklusif mouse DirectInput.
    pub fn set_directinput_exclusive(&mut self, active: bool) {
        self.directinput_exclusive = active;
        if !active {
            self.reset_warp_tracker();
        }
    }

    /// note_pointer_motion - Menandai bahwa terjadi gerak mouse sejak warp terakhir.
    pub fn note_pointer_motion(&mut self) {
        self.motion_since_warp = true;
    }

    /// on_set_cursor_pos - Mencatat pemanggilan `SetCursorPos` untuk heuristik *center-warp* FPS.
    pub fn on_set_cursor_pos(&mut self, x: i32, y: i32, now_ms: u32) {
        if !self.is_cursor_hidden() || !self.motion_since_warp {
            return;
        }
        self.motion_since_warp = false;
        let same_target = match self.last_warp_pos {
            Some((lx, ly)) => {
                x.saturating_sub(lx).unsigned_abs() <= WARP_RADIUS_PX
                    && y.saturating_sub(ly).unsigned_abs() <= WARP_RADIUS_PX
                    && now_ms.wrapping_sub(self.last_warp_ms) <= WARP_WINDOW_MS
            }
            None => false,
        };
        if same_target {
            self.warp_hits = self.warp_hits.saturating_add(1);
        } else {
            self.warp_hits = 1;
        }
        self.last_warp_pos = Some((x, y));
        self.last_warp_ms = now_ms;
        if self.warp_hits >= WARP_PROMOTE_HITS {
            self.warp_locked = true;
        }
    }

    /// on_focus_lost - Memaksa pelepasan constraint & reset tracker saat jendela kehilangan fokus.
    pub fn on_focus_lost(&mut self) {
        self.clip_rect = None;
        self.directinput_exclusive = false;
        self.warp_locked = false;
        self.reset_warp_tracker();
    }

    /// on_window_destroyed - Memaksa pelepasan constraint & reset tracker saat jendela dihancurkan.
    pub fn on_window_destroyed(&mut self) {
        self.on_focus_lost();
    }
}

/// RawInputRegFlags - Status pendaftaran dan flag `RAWINPUTDEVICE.dwFlags` per jenis perangkat.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawInputRegFlags {
    registered: bool,
    dw_flags: u32,
}

impl RawInputRegFlags {
    /// Flag pencabutan pendaftaran perangkat (`RIDEV_REMOVE`).
    pub const RIDEV_REMOVE: u32 = 0x0000_0001;
    /// Flag penerimaan semua usage dalam satu usage page (`RIDEV_PAGEONLY`).
    pub const RIDEV_PAGEONLY: u32 = 0x0000_0020;
    /// Flag penekanan pesan legacy `WM_*` (`RIDEV_NOLEGACY`).
    pub const RIDEV_NOLEGACY: u32 = 0x0000_0030;
    /// Flag penerimaan `WM_INPUT` saat jendela tidak fokus (`RIDEV_INPUTSINK`).
    pub const RIDEV_INPUTSINK: u32 = 0x0000_0100;
    /// Flag penerimaan `WM_INPUT_DEVICE_CHANGE` saat perangkat tiba/dicabut (`RIDEV_DEVNOTIFY`).
    pub const RIDEV_DEVNOTIFY: u32 = 0x0000_2000;

    /// wants_devnotify - `true` bila `RIDEV_DEVNOTIFY` aktif pada perangkat terdaftar.
    pub const fn wants_devnotify(&self) -> bool {
        self.registered && (self.dw_flags & Self::RIDEV_DEVNOTIFY) != 0
    }

    /// apply_flags - Menerapkan `dw_flags` dari `RegisterRawInputDevices`.
    pub fn apply_flags(&mut self, dw_flags: u32) {
        if (dw_flags & Self::RIDEV_REMOVE) != 0 {
            self.registered = false;
            self.dw_flags = 0;
        } else {
            self.registered = true;
            self.dw_flags = dw_flags;
        }
    }

    /// is_registered - `true` bila perangkat aktif terdaftar menerima `WM_INPUT`.
    pub const fn is_registered(&self) -> bool {
        self.registered
    }

    /// suppress_legacy - `true` bila `RIDEV_NOLEGACY` aktif pada perangkat terdaftar.
    pub const fn suppress_legacy(&self) -> bool {
        self.registered && (self.dw_flags & Self::RIDEV_NOLEGACY) == Self::RIDEV_NOLEGACY
    }

    /// wants_inputsink - `true` bila `RIDEV_INPUTSINK` aktif pada perangkat terdaftar.
    pub const fn wants_inputsink(&self) -> bool {
        self.registered && (self.dw_flags & Self::RIDEV_INPUTSINK) != 0
    }
}

/// FractionalAccumulator - Akumulator sub-pixel `f64` bebas-kehilangan untuk delta mouse relatif.
#[derive(Clone, Copy, Debug, Default)]
pub struct FractionalAccumulator {
    rem_x: f64,
    rem_y: f64,
}

impl FractionalAccumulator {
    /// new - Membuat akumulator sub-pixel baru bernilai nol.
    pub const fn new() -> Self {
        Self {
            rem_x: 0.0,
            rem_y: 0.0,
        }
    }

    /// accumulate - Menambahkan `(dx, dy)` sub-pixel dan mengeluarkan bagian bulat `(i32, i32)`.
    pub fn accumulate(&mut self, dx: f64, dy: f64) -> (i32, i32) {
        let total_x = if dx.is_finite() {
            self.rem_x + dx
        } else {
            self.rem_x
        };
        let total_y = if dy.is_finite() {
            self.rem_y + dy
        } else {
            self.rem_y
        };
        let ix = total_x as i32;
        let iy = total_y as i32;
        self.rem_x = total_x - f64::from(ix);
        self.rem_y = total_y - f64::from(iy);
        (ix, iy)
    }

    /// reset - Menghapus sisa fraksional sub-pixel.
    pub fn reset(&mut self) {
        self.rem_x = 0.0;
        self.rem_y = 0.0;
    }
}

/// ScrollAxisInput - Gabungan event gulir Wayland dalam satu frame `wl_pointer`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ScrollAxisInput {
    /// Nilai presisi tinggi `wl_pointer.axis_value120` (v8).
    pub value120: Option<i32>,
    /// Nilai klik diskrit `wl_pointer.axis_discrete` (v5).
    pub discrete: Option<i32>,
    /// Nilai kontinu `wl_pointer.axis` dalam unit logis (`wl_fixed_t / 256.0`, v1..v4).
    pub continuous: Option<f64>,
}

fn round_f64_saturating_i32(val: f64) -> i32 {
    if !val.is_finite() {
        return 0;
    }
    if val >= 0.0 {
        (val + 0.5) as i32
    } else {
        (val - 0.5) as i32
    }
}

/// resolve_scroll_delta_120 - Memilih delta `WHEEL_DELTA` (120/notch) dengan prioritas v8 -> v5 -> v1.
pub fn resolve_scroll_delta_120(input: ScrollAxisInput, invert_for_win32: bool) -> i16 {
    let raw: i32 = if let Some(v120) = input.value120 {
        v120
    } else if let Some(disc) = input.discrete {
        disc.saturating_mul(120)
    } else if let Some(cont) = input.continuous {
        if !cont.is_finite() || cont == 0.0 {
            0
        } else {
            let scaled = round_f64_saturating_i32(cont * 8.0);
            if scaled == 0 {
                if cont > 0.0 { 1 } else { -1 }
            } else {
                scaled
            }
        }
    } else {
        0
    };
    let oriented = if invert_for_win32 {
        raw.saturating_neg()
    } else {
        raw
    };
    let clamped = oriented.clamp(i32::from(i16::MIN), i32::from(i16::MAX));
    i16::try_from(clamped).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::window_types::RectLayout;

    #[test]
    fn input_fabric_confined_large_rect_stays_confined_even_when_cursor_hidden() {
        let mut fsm = PointerModeMachine::new();
        assert_eq!(fsm.mode(), PointerConstraintMode::Free);
        assert!(!fsm.should_hide_os_cursor());

        let full = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        fsm.set_clip_cursor(Some(full));
        assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));
        assert_eq!(fsm.active_clip_rect(), Some(full));
        assert!(!fsm.should_hide_os_cursor());

        // UI *software cursor*: kursor OS disembunyikan tetapi clip besar tetap `Confined`.
        assert_eq!(fsm.show_cursor(false), -1);
        assert!(fsm.should_hide_os_cursor());
        assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));

        // Clip titik (0x0 / 1x1 / <=2px) naik ke `Locked(ClipPoint)`.
        let point = RectLayout {
            left: 960,
            top: 540,
            right: 960,
            bottom: 540,
        };
        fsm.set_clip_cursor(Some(point));
        assert_eq!(
            fsm.mode(),
            PointerConstraintMode::Locked(PointerLockReason::ClipPoint)
        );

        fsm.set_clip_cursor(None);
        assert_eq!(fsm.mode(), PointerConstraintMode::Free);
        assert_eq!(fsm.active_clip_rect(), None);
        assert!(fsm.should_hide_os_cursor());
    }

    #[test]
    fn input_fabric_warp_detection_promotes_only_when_hidden_with_motion() {
        let mut fsm = PointerModeMachine::new();
        let full = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        fsm.set_clip_cursor(Some(full));
        assert_eq!(fsm.show_cursor(false), -1);

        // Tanpa gerak mouse di antara warp -> tidak boleh promosi.
        fsm.on_set_cursor_pos(960, 540, 100);
        fsm.on_set_cursor_pos(960, 540, 120);
        fsm.on_set_cursor_pos(960, 540, 140);
        assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));

        // Jeda > 250 ms -> counter reset, tidak boleh promosi.
        fsm.note_pointer_motion();
        fsm.on_set_cursor_pos(960, 540, 500);
        fsm.note_pointer_motion();
        fsm.on_set_cursor_pos(960, 540, 800);
        assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));

        // 3x gerak + warp dalam jendela 250 ms saat kursor tersembunyi -> promosi `CursorWarp`.
        fsm.note_pointer_motion();
        fsm.on_set_cursor_pos(960, 540, 1000);
        fsm.note_pointer_motion();
        fsm.on_set_cursor_pos(961, 541, 1050);
        fsm.note_pointer_motion();
        fsm.on_set_cursor_pos(959, 539, 1120);
        assert_eq!(
            fsm.mode(),
            PointerConstraintMode::Locked(PointerLockReason::CursorWarp)
        );

        // Memunculkan kursor kembali menurunkan `CursorWarp` ke `Confined(full)`.
        assert_eq!(fsm.show_cursor(true), 0);
        assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));
    }

    #[test]
    fn input_fabric_focus_lost_and_directinput_exclusive_and_scroll_priority() {
        let mut fsm = PointerModeMachine::new();
        fsm.set_directinput_exclusive(true);
        assert_eq!(
            fsm.mode(),
            PointerConstraintMode::Locked(PointerLockReason::DirectInputExclusive)
        );
        assert!(fsm.should_hide_os_cursor());

        fsm.on_focus_lost();
        assert_eq!(fsm.mode(), PointerConstraintMode::Free);
        assert_eq!(fsm.active_clip_rect(), None);

        // Prioritas scroll: value120 (v8) -> discrete (v5) -> continuous (v1).
        let v8 = ScrollAxisInput {
            value120: Some(120),
            discrete: Some(2),
            continuous: Some(15.0),
        };
        assert_eq!(resolve_scroll_delta_120(v8, true), -120);
        assert_eq!(resolve_scroll_delta_120(v8, false), 120);

        let v5 = ScrollAxisInput {
            value120: None,
            discrete: Some(-1),
            continuous: Some(-15.0),
        };
        assert_eq!(resolve_scroll_delta_120(v5, true), 120);
        assert_eq!(resolve_scroll_delta_120(v5, false), -120);

        let v1 = ScrollAxisInput {
            value120: None,
            discrete: None,
            continuous: Some(15.0),
        };
        assert_eq!(resolve_scroll_delta_120(v1, true), -120);
        assert_eq!(resolve_scroll_delta_120(v1, false), 120);

        let tiny = ScrollAxisInput {
            value120: None,
            discrete: None,
            continuous: Some(0.05),
        };
        assert_eq!(resolve_scroll_delta_120(tiny, true), -1);
        assert_eq!(resolve_scroll_delta_120(tiny, false), 1);

        // Akumulator fraksional mempertahankan sisa sub-pixel tanpa kehilangan delta.
        let mut acc = FractionalAccumulator::new();
        assert_eq!(acc.accumulate(0.6, -0.6), (0, 0));
        assert_eq!(acc.accumulate(0.6, -0.6), (1, -1));
        acc.reset();
        assert_eq!(acc.accumulate(0.5, 0.5), (0, 0));

        // RawInputRegFlags.
        let mut reg = RawInputRegFlags::default();
        assert!(!reg.is_registered());
        reg.apply_flags(RawInputRegFlags::RIDEV_NOLEGACY | RawInputRegFlags::RIDEV_INPUTSINK);
        assert!(reg.is_registered());
        assert!(reg.suppress_legacy());
        assert!(reg.wants_inputsink());
        reg.apply_flags(RawInputRegFlags::RIDEV_REMOVE);
        assert!(!reg.is_registered());
        assert!(!reg.suppress_legacy());
        assert!(!reg.wants_inputsink());
    }
}
