// Copyright (c) budicuy by dolphin developer 2026
//! Hub gamepad pull-driven berbasis Linux `inotify` + `evdev` + `FF_RUMBLE` dan backend `HidDeviceHook`.

use std::ffi::{CString, c_char, c_int};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use linux_host::runtime::hid_hook::{HID_HANDLE_BASE, HID_HANDLE_END, HidDeviceHook, HidReadOutcome};
use linux_host::platform::syscall::{PollFdLayout, sys_poll};
use windows_runtime::input::hid_gamepad::{
    CanonicalGamepadState, HID_INPUT_REPORT_LEN, MAX_GAMEPAD_SLOTS, POV_CENTERED,
    assign_universal_hid_ids, decode_hid_output_rumble, encode_hid_input_report,
    format_hid_device_path,
};
use windows_runtime::input::xinput_types::{
    AxisPolarity, EvdevAxisRange, GamepadButtonState, normalize_axis_i16, normalize_trigger_u8,
};

const O_NONBLOCK: i32 = 0x800;
const IN_NONBLOCK: c_int = 0x800;
const IN_CLOEXEC: c_int = 0x80000;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_ATTRIB: u32 = 0x0000_0004;

const ERRNO_EINTR: i32 = 4;
const ERRNO_EIO: i32 = 5;
const ERRNO_ENODEV: i32 = 19;
const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;

// Konstanta Linux `evdev` terverifikasi terhadap `/usr/include/linux/input.h`.
const EV_KEY: u16 = 1;
const EV_ABS: u16 = 3;
const EV_FF: u16 = 21;
const FF_RUMBLE: u16 = 0x50;

const BTN_TRIGGER: usize = 0x120;
const BTN_SOUTH: usize = 0x130;
const ABS_X: usize = 0;
const ABS_Y: usize = 1;
const ABS_Z: usize = 2;
const ABS_RX: usize = 3;
const ABS_RY: usize = 4;
const ABS_RZ: usize = 5;
const ABS_HAT0X: usize = 16;
const ABS_HAT0Y: usize = 17;

const EVIOCGID: u64 = 0x8008_4502;
const EVIOCGNAME_128: u64 = 0x8080_4506;
const EVIOCGBIT_EV: u64 = 0x8008_4520;
const EVIOCGBIT_KEY: u64 = 0x8060_4521;
const EVIOCGBIT_ABS: u64 = 0x8008_4523;
const EVIOCGBIT_FF: u64 = 0x8010_4535;
const EVIOCGABS_BASE: u64 = 0x8018_4540;
const EVIOCSFF: u64 = 0x4030_4580;
const EVIOCRMFF: u64 = 0x4004_4581;

const MAX_HID_OPEN_HANDLES: usize = 64;
const SYNC_POLL_SLICE_MS: i32 = 50;

unsafe extern "C" {
    fn dup(oldfd: c_int) -> c_int;
    fn ioctl(fd: c_int, request: u64, ...) -> c_int;
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
}

/// InputEventLayout - Representasi ABI `struct input_event` Linux x86-64 (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InputEventLayout {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub event_type: u16,
    pub code: u16,
    pub value: i32,
}

const _: () = assert!(core::mem::size_of::<InputEventLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(InputEventLayout, event_type) == 16);
const _: () = assert!(core::mem::offset_of!(InputEventLayout, code) == 18);
const _: () = assert!(core::mem::offset_of!(InputEventLayout, value) == 20);

/// InputAbsInfoLayout - Representasi ABI `struct input_absinfo` Linux (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InputAbsInfoLayout {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

const _: () = assert!(core::mem::size_of::<InputAbsInfoLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(InputAbsInfoLayout, minimum) == 4);
const _: () = assert!(core::mem::offset_of!(InputAbsInfoLayout, maximum) == 8);

/// InputIdLayout - Representasi ABI `struct input_id` Linux (8 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct InputIdLayout {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

const _: () = assert!(core::mem::size_of::<InputIdLayout>() == 8);

/// FfRumbleEffectLayout - Representasi ABI `struct ff_rumble_effect` Linux (4 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FfRumbleEffectLayout {
    pub strong_magnitude: u16,
    pub weak_magnitude: u16,
}

const _: () = assert!(core::mem::size_of::<FfRumbleEffectLayout>() == 4);

/// FfEffectLayout - Representasi ABI `struct ff_effect` Linux x86-64 (48 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FfEffectLayout {
    pub effect_type: u16,
    pub id: i16,
    pub direction: u16,
    pub trigger_button: u16,
    pub trigger_interval: u16,
    pub replay_length: u16,
    pub replay_delay: u16,
    pub pad0: u16,
    pub u_rumble: FfRumbleEffectLayout,
    pub u_pad: [u8; 28],
}

const _: () = assert!(core::mem::size_of::<FfEffectLayout>() == 48);
const _: () = assert!(core::mem::offset_of!(FfEffectLayout, id) == 2);
const _: () = assert!(core::mem::offset_of!(FfEffectLayout, replay_length) == 10);
const _: () = assert!(core::mem::offset_of!(FfEffectLayout, u_rumble) == 16);

fn test_bit(bytes: &[u8], bit: usize) -> bool {
    let byte_idx = bit / 8;
    let bit_idx = bit % 8;
    bytes
        .get(byte_idx)
        .is_some_and(|b| (b & (1u8 << bit_idx)) != 0)
}

/// is_gamepad_capabilities - Menyaring hanya gamepad/joystick nyata (menolak keyboard/mouse/touchpad/power).
pub(crate) fn is_gamepad_capabilities(ev_bits: &[u8], key_bits: &[u8], abs_bits: &[u8]) -> bool {
    if !test_bit(ev_bits, usize::from(EV_KEY)) || !test_bit(ev_bits, usize::from(EV_ABS)) {
        return false;
    }
    let has_button = test_bit(key_bits, BTN_SOUTH) || test_bit(key_bits, BTN_TRIGGER);
    let has_axes = test_bit(abs_bits, ABS_X) && test_bit(abs_bits, ABS_Y);
    has_button && has_axes
}

fn is_disconnect_errno(errno: i32) -> bool {
    errno == ERRNO_ENODEV || errno == ERRNO_EIO
}

fn query_abs_range(fd: c_int, axis: usize) -> Option<EvdevAxisRange> {
    let mut info = InputAbsInfoLayout::default();
    let req = EVIOCGABS_BASE.checked_add(u64::try_from(axis).ok()?)?;
    // SAFETY: `info` valid dan writable 24 byte sesuai `EVIOCGABS`.
    if unsafe { ioctl(fd, req, &mut info) } < 0 {
        return None;
    }
    Some(EvdevAxisRange {
        min: info.minimum,
        max: info.maximum,
    })
}

struct AxisRanges {
    lx: EvdevAxisRange,
    ly: EvdevAxisRange,
    rx: EvdevAxisRange,
    ry: EvdevAxisRange,
    lt: EvdevAxisRange,
    rt: EvdevAxisRange,
}

impl Default for AxisRanges {
    fn default() -> Self {
        let stick = EvdevAxisRange {
            min: -32768,
            max: 32767,
        };
        let trig = EvdevAxisRange { min: 0, max: 255 };
        Self {
            lx: stick,
            ly: stick,
            rx: stick,
            ry: stick,
            lt: trig,
            rt: trig,
        }
    }
}

fn hat_xy_to_pov(hx: i32, hy: i32) -> u32 {
    match (hx.signum(), hy.signum()) {
        (0, -1) => 0,
        (1, -1) => 4_500,
        (1, 0) => 9_000,
        (1, 1) => 13_500,
        (0, 1) => 18_000,
        (-1, 1) => 22_500,
        (-1, 0) => 27_000,
        (-1, -1) => 31_500,
        _ => POV_CENTERED,
    }
}

fn evdev_key_to_generic_bit(code: u16) -> Option<u32> {
    let idx = match code {
        0x130 => 0,  // BTN_SOUTH / A
        0x131 => 1,  // BTN_EAST / B
        0x133 => 2,  // BTN_NORTH / X
        0x134 => 3,  // BTN_WEST / Y
        0x136 => 4,  // BTN_TL
        0x137 => 5,  // BTN_TR
        0x13A => 6,  // BTN_SELECT
        0x13B => 7,  // BTN_START
        0x13D => 8,  // BTN_THUMBL
        0x13E => 9,  // BTN_THUMBR
        0x13C => 10, // BTN_MODE
        0x138 => 11, // BTN_TL2
        0x139 => 12, // BTN_TR2
        // Joystick klasik (`BTN_TRIGGER..=BTN_DEAD`) dipetakan ke bit `16..=31` agar tidak bentrok dengan gamepad.
        0x120..=0x12F => 16 + u32::from(code - 0x120),
        _ => return None,
    };
    Some(1u32 << idx)
}

struct EvdevDevice {
    file: File,
    path: PathBuf,
    dev_gen: u64,
    writable: bool,
    supports_ff: bool,
    ff_effect_id: i16,
    ranges: AxisRanges,
    hat_x: i32,
    hat_y: i32,
    dpad_mask: u8,
    xinput_state: GamepadButtonState,
    canonical: CanonicalGamepadState,
    last_hid_gen: u32,
}

impl EvdevDevice {
    #[cfg(test)]
    fn dummy_for_test(file: File, path: &str, slot: usize) -> Self {
        let mut canonical = CanonicalGamepadState::neutral(slot);
        canonical.connected = true;
        Self {
            file,
            path: PathBuf::from(path),
            dev_gen: 1,
            writable: false,
            supports_ff: false,
            ff_effect_id: -1,
            ranges: AxisRanges::default(),
            hat_x: 0,
            hat_y: 0,
            dpad_mask: 0,
            xinput_state: GamepadButtonState::new(),
            canonical,
            last_hid_gen: 0,
        }
    }

    fn try_open(path: &Path, slot: usize) -> Option<Self> {
        let (file, writable) = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(path)
        {
            Ok(f) => (f, true),
            Err(_) => {
                let f = OpenOptions::new()
                    .read(true)
                    .custom_flags(O_NONBLOCK)
                    .open(path)
                    .ok()?;
                (f, false)
            }
        };
        let fd = file.as_raw_fd();

        let mut ev_bits = [0u8; 8];
        // SAFETY: `ev_bits` berkapasitas 8 byte sesuai `EVIOCGBIT(0, 8)`.
        if unsafe { ioctl(fd, EVIOCGBIT_EV, ev_bits.as_mut_ptr()) } < 0 {
            return None;
        }
        let mut key_bits = [0u8; 96];
        // SAFETY: `key_bits` berkapasitas 96 byte sesuai `EVIOCGBIT(EV_KEY, 96)`.
        if unsafe { ioctl(fd, EVIOCGBIT_KEY, key_bits.as_mut_ptr()) } < 0 {
            return None;
        }
        let mut abs_bits = [0u8; 8];
        // SAFETY: `abs_bits` berkapasitas 8 byte sesuai `EVIOCGBIT(EV_ABS, 8)`.
        if unsafe { ioctl(fd, EVIOCGBIT_ABS, abs_bits.as_mut_ptr()) } < 0 {
            return None;
        }
        if !is_gamepad_capabilities(&ev_bits, &key_bits, &abs_bits) {
            return None;
        }

        let mut ff_bits = [0u8; 16];
        // SAFETY: `ff_bits` berkapasitas 16 byte sesuai `EVIOCGBIT(EV_FF, 16)`.
        let has_ff = test_bit(&ev_bits, usize::from(EV_FF))
            && unsafe { ioctl(fd, EVIOCGBIT_FF, ff_bits.as_mut_ptr()) } >= 0
            && test_bit(&ff_bits, usize::from(FF_RUMBLE));

        let mut id = InputIdLayout::default();
        // SAFETY: `id` valid dan writable 8 byte sesuai `EVIOCGID`.
        let _ = unsafe { ioctl(fd, EVIOCGID, &mut id) };

        let mut name_buf = [0u8; 128];
        // SAFETY: `name_buf` valid dan writable 128 byte sesuai `EVIOCGNAME(128)`.
        let name_len = unsafe { ioctl(fd, EVIOCGNAME_128, name_buf.as_mut_ptr()) };
        if name_len <= 0 {
            let fallback = b"Standard Gamepad";
            name_buf[..fallback.len()].copy_from_slice(fallback);
        }

        let mut ranges = AxisRanges::default();
        if let Some(r) = query_abs_range(fd, ABS_X) {
            ranges.lx = r;
        }
        if let Some(r) = query_abs_range(fd, ABS_Y) {
            ranges.ly = r;
        }
        if let Some(r) = query_abs_range(fd, ABS_RX) {
            ranges.rx = r;
        }
        if let Some(r) = query_abs_range(fd, ABS_RY) {
            ranges.ry = r;
        }
        if let Some(r) = query_abs_range(fd, ABS_Z) {
            ranges.lt = r;
        }
        if let Some(r) = query_abs_range(fd, ABS_RZ) {
            ranges.rt = r;
        }

        let (hid_vid, hid_pid, _) = assign_universal_hid_ids(slot);
        let mut canonical = CanonicalGamepadState::neutral(slot);
        canonical.connected = true;
        canonical.hw_vendor_id = id.vendor;
        canonical.hw_product_id = id.product;
        canonical.hid_vendor_id = hid_vid;
        canonical.hid_product_id = hid_pid;
        canonical.version = if id.version == 0 { 0x0100 } else { id.version };
        canonical.name_utf8 = name_buf;

        static NEXT_DEV_GEN: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let dev_gen = NEXT_DEV_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(Self {
            file,
            path: path.to_path_buf(),
            dev_gen,
            writable,
            supports_ff: has_ff,
            ff_effect_id: -1,
            ranges,
            hat_x: 0,
            hat_y: 0,
            dpad_mask: 0,
            xinput_state: GamepadButtonState::new(),
            canonical,
            last_hid_gen: 0,
        })
    }

    fn drain_events(&mut self) -> Result<(), i32> {
        let mut raw = [0u8; 24];
        let mut changed = false;
        loop {
            match self.file.read(&mut raw) {
                Ok(24) => {
                    let event_type = u16::from_ne_bytes([raw[16], raw[17]]);
                    let code = u16::from_ne_bytes([raw[18], raw[19]]);
                    let value = i32::from_ne_bytes([raw[20], raw[21], raw[22], raw[23]]);
                    match event_type {
                        EV_KEY => {
                            let pressed = value != 0;
                            if self.xinput_state.apply_evdev_key(code, pressed) {
                                changed = true;
                            }
                            if let Some(dpad_bit) = match code {
                                0x220 => Some(0x01u8), // BTN_DPAD_UP
                                0x221 => Some(0x02u8), // BTN_DPAD_DOWN
                                0x222 => Some(0x04u8), // BTN_DPAD_LEFT
                                0x223 => Some(0x08u8), // BTN_DPAD_RIGHT
                                _ => None,
                            } {
                                let prev = self.dpad_mask;
                                if pressed {
                                    self.dpad_mask |= dpad_bit;
                                } else {
                                    self.dpad_mask &= !dpad_bit;
                                }
                                if self.dpad_mask != prev {
                                    let dx = i32::from((self.dpad_mask & 0x08) != 0)
                                        - i32::from((self.dpad_mask & 0x04) != 0);
                                    let dy = i32::from((self.dpad_mask & 0x02) != 0)
                                        - i32::from((self.dpad_mask & 0x01) != 0);
                                    self.canonical.pov_hundredths_deg = hat_xy_to_pov(dx, dy);
                                    changed = true;
                                }
                            }
                            if let Some(bit) = evdev_key_to_generic_bit(code) {
                                let prev = self.canonical.buttons_mask;
                                if pressed {
                                    self.canonical.buttons_mask |= bit;
                                } else {
                                    self.canonical.buttons_mask &= !bit;
                                }
                                if self.canonical.buttons_mask != prev {
                                    changed = true;
                                }
                            }
                            if code == 0x13C {
                                self.canonical.guide_pressed = pressed;
                            }
                        }
                        EV_ABS => {
                            let axis_changed = match usize::from(code) {
                                ABS_X => {
                                    let v = normalize_axis_i16(
                                        value,
                                        self.ranges.lx,
                                        AxisPolarity::Normal,
                                    );
                                    let diff = v != self.xinput_state.thumb_lx;
                                    self.xinput_state.thumb_lx = v;
                                    self.canonical.lx = v;
                                    diff
                                }
                                ABS_Y => {
                                    let v = normalize_axis_i16(
                                        value,
                                        self.ranges.ly,
                                        AxisPolarity::Inverted,
                                    );
                                    let diff = v != self.xinput_state.thumb_ly;
                                    self.xinput_state.thumb_ly = v;
                                    self.canonical.ly = v;
                                    diff
                                }
                                ABS_RX => {
                                    let v = normalize_axis_i16(
                                        value,
                                        self.ranges.rx,
                                        AxisPolarity::Normal,
                                    );
                                    let diff = v != self.xinput_state.thumb_rx;
                                    self.xinput_state.thumb_rx = v;
                                    self.canonical.rx = v;
                                    diff
                                }
                                ABS_RY => {
                                    let v = normalize_axis_i16(
                                        value,
                                        self.ranges.ry,
                                        AxisPolarity::Inverted,
                                    );
                                    let diff = v != self.xinput_state.thumb_ry;
                                    self.xinput_state.thumb_ry = v;
                                    self.canonical.ry = v;
                                    diff
                                }
                                ABS_Z => {
                                    let v = normalize_trigger_u8(value, self.ranges.lt);
                                    let diff = v != self.xinput_state.left_trigger;
                                    self.xinput_state.left_trigger = v;
                                    self.canonical.lt = v;
                                    diff
                                }
                                ABS_RZ => {
                                    let v = normalize_trigger_u8(value, self.ranges.rt);
                                    let diff = v != self.xinput_state.right_trigger;
                                    self.xinput_state.right_trigger = v;
                                    self.canonical.rt = v;
                                    diff
                                }
                                ABS_HAT0X => {
                                    self.hat_x = value;
                                    let d1 = self.xinput_state.apply_evdev_hat_x(value);
                                    let pov = hat_xy_to_pov(self.hat_x, self.hat_y);
                                    let d2 = pov != self.canonical.pov_hundredths_deg;
                                    self.canonical.pov_hundredths_deg = pov;
                                    d1 || d2
                                }
                                ABS_HAT0Y => {
                                    self.hat_y = value;
                                    let d1 = self.xinput_state.apply_evdev_hat_y(value);
                                    let pov = hat_xy_to_pov(self.hat_x, self.hat_y);
                                    let d2 = pov != self.canonical.pov_hundredths_deg;
                                    self.canonical.pov_hundredths_deg = pov;
                                    d1 || d2
                                }
                                _ => false,
                            };
                            if axis_changed {
                                changed = true;
                            }
                        }
                        _ => {}
                    }
                }
                Ok(_) => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err.raw_os_error().unwrap_or(ERRNO_EIO)),
            }
        }
        if changed {
            self.canonical.xinput_buttons = self.xinput_state.buttons;
            self.canonical.generation = self.canonical.generation.wrapping_add(1);
        }
        Ok(())
    }

    fn set_rumble(&mut self, left: u16, right: u16) -> Result<(), i32> {
        self.canonical.rumble_left = left;
        self.canonical.rumble_right = right;
        if !self.writable || !self.supports_ff {
            return Ok(());
        }
        let mut effect = FfEffectLayout {
            effect_type: FF_RUMBLE,
            id: self.ff_effect_id,
            replay_length: 1000,
            u_rumble: FfRumbleEffectLayout {
                strong_magnitude: left,
                weak_magnitude: right,
            },
            ..FfEffectLayout::default()
        };
        let fd = self.file.as_raw_fd();
        // SAFETY: `effect` valid dan writable 48 byte sesuai `EVIOCSFF`.
        if unsafe { ioctl(fd, EVIOCSFF, &mut effect) } < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if is_disconnect_errno(errno) {
                return Err(errno);
            }
            return Ok(());
        }
        self.ff_effect_id = effect.id;
        let play = InputEventLayout {
            event_type: EV_FF,
            code: u16::from_ne_bytes(effect.id.to_ne_bytes()),
            value: 1,
            ..InputEventLayout::default()
        };
        // SAFETY: `play` adalah struct `#[repr(C)]` POD 24 byte.
        let bytes =
            unsafe { core::slice::from_raw_parts(core::ptr::from_ref(&play).cast::<u8>(), 24) };
        if let Err(err) = self.file.write_all(bytes) {
            let errno = err.raw_os_error().unwrap_or(0);
            if is_disconnect_errno(errno) {
                return Err(errno);
            }
        }
        Ok(())
    }
}

impl Drop for EvdevDevice {
    fn drop(&mut self) {
        if self.writable && self.ff_effect_id >= 0 {
            let fd = self.file.as_raw_fd();
            // SAFETY: `EVIOCRMFF` menerima ID efek valid dari `EVIOCSFF`.
            let _ = unsafe { ioctl(fd, EVIOCRMFF, i32::from(self.ff_effect_id)) };
        }
    }
}

fn disconnect_evdev_slot(slot: &mut Option<EvdevDevice>, errno: i32) -> bool {
    if slot.is_some() && is_disconnect_errno(errno) {
        *slot = None;
        return true;
    }
    false
}

struct OpenHidHandle {
    active: bool,
    handle: u64,
    slot: usize,
    last_read_gen: u32,
    sync_waiters: u32,
    cancelled: bool,
}

impl OpenHidHandle {
    const fn empty() -> Self {
        Self {
            active: false,
            handle: 0,
            slot: 0,
            last_read_gen: 0,
            sync_waiters: 0,
            cancelled: false,
        }
    }
}

/// EvdevHub - Sumber kebenaran pull-driven untuk 8 slot gamepad (`inotify` + `evdev`).
pub struct EvdevHub {
    watch_dir: PathBuf,
    inotify_file: Option<File>,
    initial_scan_done: bool,
    slots: [Option<EvdevDevice>; MAX_GAMEPAD_SLOTS],
    hid_handles: [OpenHidHandle; MAX_HID_OPEN_HANDLES],
    next_hid_handle: u64,
    hotplug_events: Vec<(usize, bool)>,
}

impl EvdevHub {
    /// new_default - Membuat `EvdevHub` yang memantau `/dev/input` via `inotify`.
    pub fn new_default() -> Self {
        Self::new_for_dir(Path::new("/dev/input"))
    }

    /// new_for_dir - Membuat `EvdevHub` untuk direktori khusus (isolasi unit test).
    pub fn new_for_dir(dir: &Path) -> Self {
        // SAFETY: `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` aman dipanggil tanpa argumen pointer.
        let ino_fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        let inotify_file = if ino_fd >= 0 {
            if let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) {
                // SAFETY: `ino_fd` valid dan `c_path` null-terminated valid selama panggilan.
                let wd = unsafe {
                    inotify_add_watch(ino_fd, c_path.as_ptr(), IN_CREATE | IN_DELETE | IN_ATTRIB)
                };
                if wd >= 0 {
                    // SAFETY: Kepemilikan `ino_fd` diserahkan ke `File`.
                    Some(unsafe { File::from_raw_fd(ino_fd) })
                } else {
                    // SAFETY: `wd < 0`, tutup `ino_fd` untuk mencegah kebocoran FD.
                    let _ = unsafe { File::from_raw_fd(ino_fd) };
                    None
                }
            } else {
                // SAFETY: Tutup `ino_fd` bila konversi path gagal.
                let _ = unsafe { File::from_raw_fd(ino_fd) };
                None
            }
        } else {
            None
        };
        Self {
            watch_dir: dir.to_path_buf(),
            inotify_file,
            initial_scan_done: false,
            slots: [None, None, None, None, None, None, None, None],
            hid_handles: [const { OpenHidHandle::empty() }; MAX_HID_OPEN_HANDLES],
            next_hid_handle: HID_HANDLE_BASE,
            hotplug_events: Vec::new(),
        }
    }

    fn drain_inotify(&mut self) -> bool {
        let Some(file) = self.inotify_file.as_mut() else {
            return false;
        };
        let mut saw_event = false;
        let mut buf = [0u8; 512];
        loop {
            match file.read(&mut buf) {
                Ok(n) if n > 0 => saw_event = true,
                Ok(_) => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        saw_event
    }

    fn scan_directory(&mut self, emit_hotplug: bool) {
        let Ok(entries) = fs::read_dir(&self.watch_dir) else {
            return;
        };
        let mut candidates: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| s.starts_with("event")) {
                candidates.push(entry.path());
            }
        }
        candidates.sort();
        for path in candidates {
            if self
                .slots
                .iter()
                .any(|s| s.as_ref().is_some_and(|d| d.path == path))
            {
                continue;
            }
            let Some(empty_idx) = self.slots.iter().position(Option::is_none) else {
                break;
            };
            if let Some(dev) = EvdevDevice::try_open(&path, empty_idx) {
                self.slots[empty_idx] = Some(dev);
                if emit_hotplug {
                    self.hotplug_events.push((empty_idx, true));
                }
            }
        }
    }

    /// poll_all - Menguras fd `evdev` aktif terlebih dahulu lalu rescan `inotify` bila ada perubahan/disconnect.
    pub fn poll_all(&mut self) {
        let mut disconnected_any = false;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(dev) = slot.as_mut()
                && let Err(errno) = dev.drain_events()
                && disconnect_evdev_slot(slot, errno)
            {
                self.hotplug_events.push((idx, false));
                disconnected_any = true;
            }
        }
        let is_initial = !self.initial_scan_done;
        let need_scan = is_initial || self.drain_inotify() || disconnected_any;
        if need_scan {
            self.initial_scan_done = true;
            self.scan_directory(!is_initial);
        }
    }

    /// drain_hotplug_events - Melakukan `poll_all` lalu menguras transisi `(slot, connected)`.
    pub fn drain_hotplug_events(&mut self) -> Vec<(usize, bool)> {
        self.poll_all();
        core::mem::take(&mut self.hotplug_events)
    }

    /// snapshot_slot - Mengembalikan salinan `CanonicalGamepadState` untuk `slot` bila terhubung.
    pub fn snapshot_slot(&mut self, slot: usize) -> Option<CanonicalGamepadState> {
        if slot >= MAX_GAMEPAD_SLOTS {
            return None;
        }
        self.poll_all();
        self.slots[slot].as_ref().map(|d| d.canonical)
    }

    /// active_slots - Mengembalikan seluruh pasangan `(slot, CanonicalGamepadState)` yang sedang aktif.
    pub fn active_slots(&mut self) -> Vec<(usize, CanonicalGamepadState)> {
        self.poll_all();
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|d| (i, d.canonical)))
            .collect()
    }

    /// set_rumble - Meneruskan perintah getaran motor ke perangkat `evdev` pada `slot`.
    pub fn set_rumble(&mut self, slot: usize, left: u16, right: u16) -> Result<(), u32> {
        if slot >= MAX_GAMEPAD_SLOTS {
            return Err(1167);
        }
        self.poll_all();
        let Some(dev) = self.slots[slot].as_mut() else {
            return Err(1167);
        };
        if let Err(errno) = dev.set_rumble(left, right)
            && disconnect_evdev_slot(&mut self.slots[slot], errno)
        {
            self.hotplug_events.push((slot, false));
            return Err(1167);
        }
        Ok(())
    }

    /// drain_hid_events - Mengembalikan laporan HID 16B untuk setiap slot yang `generation`-nya berubah.
    pub fn drain_hid_events(&mut self) -> Vec<(usize, [u8; HID_INPUT_REPORT_LEN])> {
        self.poll_all();
        let mut out = Vec::new();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(dev) = slot.as_mut()
                && dev.canonical.generation != dev.last_hid_gen
            {
                dev.last_hid_gen = dev.canonical.generation;
                out.push((idx, encode_hid_input_report(&dev.canonical)));
            }
        }
        out
    }

    fn slot_fd(&self, slot: usize) -> Option<i32> {
        self.slots.get(slot)?.as_ref().map(|d| d.file.as_raw_fd())
    }

    fn find_slot_by_path(&self, path_utf8: &[u8]) -> Option<usize> {
        let mut buf = [0u8; 128];
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.is_some() {
                let n = format_hid_device_path(idx, &mut buf);
                if buf[..n].eq_ignore_ascii_case(path_utf8) {
                    return Some(idx);
                }
            }
        }
        None
    }

    fn allocate_next_hid_handle(&mut self) -> Option<u64> {
        let span = HID_HANDLE_END.saturating_sub(HID_HANDLE_BASE).saturating_add(1);
        for _ in 0..span {
            let candidate = self.next_hid_handle;
            self.next_hid_handle = if candidate >= HID_HANDLE_END {
                HID_HANDLE_BASE
            } else {
                candidate + 1
            };
            if !self.hid_handles.iter().any(|h| h.active && h.handle == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn open_hid_handle(&mut self, path_utf8: &[u8]) -> Option<u64> {
        self.poll_all();
        let slot = self.find_slot_by_path(path_utf8)?;
        if !self.hid_handles.iter().any(|h| !h.active) {
            return None;
        }
        let handle = self.allocate_next_hid_handle()?;
        let entry = self.hid_handles.iter_mut().find(|h| !h.active)?;
        *entry = OpenHidHandle {
            active: true,
            handle,
            slot,
            last_read_gen: 0,
            sync_waiters: 0,
            cancelled: false,
        };
        Some(handle)
    }

    fn try_read_hid_nonblocking(
        &mut self,
        handle: u64,
        dst: &mut [u8],
        dup_fd_on_pending: bool,
    ) -> (HidReadOutcome, Option<(usize, u64, File)>) {
        self.poll_all();
        let Some(pos) = self.hid_handles.iter().position(|h| h.active && h.handle == handle) else {
            return (HidReadOutcome::Disconnected, None);
        };
        if self.hid_handles[pos].cancelled {
            self.hid_handles[pos].cancelled = false;
            return (HidReadOutcome::Error(995), None);
        }
        let slot = self.hid_handles[pos].slot;
        let Some(dev) = self.slots.get(slot).and_then(Option::as_ref) else {
            return (HidReadOutcome::Disconnected, None);
        };
        if dev.canonical.generation != self.hid_handles[pos].last_read_gen {
            let report = encode_hid_input_report(&dev.canonical);
            let n = dst.len().min(HID_INPUT_REPORT_LEN);
            dst[..n].copy_from_slice(&report[..n]);
            self.hid_handles[pos].last_read_gen = dev.canonical.generation;
            return (HidReadOutcome::Ready(n), None);
        }
        if !dup_fd_on_pending {
            return (HidReadOutcome::Pending, None);
        }
        // SAFETY: `dev.file` adalah descriptor valid yang sedang ditahan mutex; `dup` mencegah race reuse FD.
        let cloned = unsafe { dup(dev.file.as_raw_fd()) };
        if cloned < 0 {
            return (HidReadOutcome::Disconnected, None);
        }
        // SAFETY: Kepemilikan FD hasil `dup` diserahkan ke `File` sementara.
        let poll_file = unsafe { File::from_raw_fd(cloned) };
        (HidReadOutcome::Pending, Some((slot, dev.dev_gen, poll_file)))
    }
}

static GLOBAL_EVDEV_HUB: OnceLock<Mutex<EvdevHub>> = OnceLock::new();

/// global_evdev_hub - Mengembalikan singleton `EvdevHub` pull-driven in-process.
pub fn global_evdev_hub() -> &'static Mutex<EvdevHub> {
    GLOBAL_EVDEV_HUB.get_or_init(|| Mutex::new(EvdevHub::new_default()))
}

/// EvdevHidHook - Implementasi `linux_host::runtime::hid_hook::HidDeviceHook` di atas `global_evdev_hub()`.
pub struct EvdevHidHook;

/// EVDEV_HID_HOOK - Instance statis `HidDeviceHook` yang dipasang pada `RunnerOptions`.
pub static EVDEV_HID_HOOK: EvdevHidHook = EvdevHidHook;

impl HidDeviceHook for EvdevHidHook {
    fn open_device(&self, path_utf8: &[u8], _overlapped: bool) -> Option<u64> {
        let mut hub = global_evdev_hub().lock().ok()?;
        hub.open_hid_handle(path_utf8)
    }

    fn read_report(&self, handle: u64, dst: &mut [u8], overlapped: bool) -> HidReadOutcome {
        if overlapped {
            let Ok(mut hub) = global_evdev_hub().lock() else {
                return HidReadOutcome::Disconnected;
            };
            return hub.try_read_hid_nonblocking(handle, dst, false).0;
        }
        struct SyncWaitGuard(u64);
        impl Drop for SyncWaitGuard {
            fn drop(&mut self) {
                if let Ok(mut hub) = global_evdev_hub().lock()
                    && let Some(entry) =
                        hub.hid_handles.iter_mut().find(|h| h.active && h.handle == self.0)
                {
                    entry.sync_waiters = entry.sync_waiters.saturating_sub(1);
                    if entry.sync_waiters == 0 {
                        entry.cancelled = false;
                    }
                }
            }
        }
        {
            let Ok(mut hub) = global_evdev_hub().lock() else {
                return HidReadOutcome::Disconnected;
            };
            if let Some(entry) = hub.hid_handles.iter_mut().find(|h| h.active && h.handle == handle)
            {
                entry.sync_waiters = entry.sync_waiters.saturating_add(1);
            } else {
                return HidReadOutcome::Disconnected;
            }
        }
        let _wait_guard = SyncWaitGuard(handle);
        loop {
            let (outcome, poll_ctx) = {
                let Ok(mut hub) = global_evdev_hub().lock() else {
                    return HidReadOutcome::Disconnected;
                };
                hub.try_read_hid_nonblocking(handle, dst, true)
            };
            match outcome {
                HidReadOutcome::Pending => {
                    let Some((slot, dev_gen, poll_file)) = poll_ctx else {
                        return HidReadOutcome::Disconnected;
                    };
                    let mut pfd = [PollFdLayout {
                        fd: poll_file.as_raw_fd(),
                        events: POLLIN,
                        revents: 0,
                    }];
                    let poll_res = sys_poll(&mut pfd, SYNC_POLL_SLICE_MS);
                    drop(poll_file);
                    let fatal_err = match poll_res {
                        Err(errno) => errno.0 != ERRNO_EINTR,
                        Ok(_) => (pfd[0].revents & (POLLERR | POLLHUP)) != 0,
                    };
                    if fatal_err {
                        let Ok(mut hub) = global_evdev_hub().lock() else {
                            return HidReadOutcome::Disconnected;
                        };
                        if hub
                            .slots
                            .get(slot)
                            .and_then(Option::as_ref)
                            .is_some_and(|d| d.dev_gen == dev_gen)
                        {
                            disconnect_evdev_slot(&mut hub.slots[slot], ERRNO_ENODEV);
                            hub.hotplug_events.push((slot, false));
                        }
                        return HidReadOutcome::Disconnected;
                    }
                }
                other => return other,
            }
        }
    }

    fn poll_overlapped(&self, handle: u64, wait: bool, dst: &mut [u8]) -> HidReadOutcome {
        if !wait {
            let Ok(mut hub) = global_evdev_hub().lock() else {
                return HidReadOutcome::Disconnected;
            };
            return hub.try_read_hid_nonblocking(handle, dst, false).0;
        }
        self.read_report(handle, dst, false)
    }

    fn write_report(&self, handle: u64, src: &[u8]) -> Option<usize> {
        let (left, right) = decode_hid_output_rumble(src)?;
        let mut hub = global_evdev_hub().lock().ok()?;
        let slot = hub
            .hid_handles
            .iter()
            .find(|h| h.active && h.handle == handle)
            .map(|h| h.slot)?;
        hub.set_rumble(slot, left, right).ok()?;
        Some(8)
    }

    fn cancel_io(&self, handle: u64) -> bool {
        let Ok(mut hub) = global_evdev_hub().lock() else {
            return false;
        };
        if let Some(entry) = hub.hid_handles.iter_mut().find(|h| h.active && h.handle == handle) {
            if entry.sync_waiters > 0 {
                entry.cancelled = true;
            }
            return true;
        }
        false
    }

    fn close_device(&self, handle: u64) -> bool {
        let Ok(mut hub) = global_evdev_hub().lock() else {
            return false;
        };
        if let Some(entry) = hub.hid_handles.iter_mut().find(|h| h.active && h.handle == handle) {
            entry.active = false;
            return true;
        }
        false
    }

    fn query_device_path(&self, handle: u64, out: &mut [u8; 128]) -> Option<usize> {
        let hub = global_evdev_hub().lock().ok()?;
        let slot = hub
            .hid_handles
            .iter()
            .find(|h| h.active && h.handle == handle)
            .map(|h| h.slot)?;
        let _ = hub.slot_fd(slot)?;
        Some(format_hid_device_path(slot, out))
    }

    fn query_slot(&self, handle: u64) -> Option<usize> {
        let hub = global_evdev_hub().lock().ok()?;
        hub.hid_handles
            .iter()
            .find(|h| h.active && h.handle == handle)
            .map(|h| h.slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evdev_hub_isolated_dir_ignores_host_controllers() {
        let dir = std::env::temp_dir().join(format!("evdev-hub-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        hub.poll_all();
        assert!(hub.active_slots().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hub_classify_rejects_keyboard_mouse_and_accepts_gamepad() {
        let mut ev_kbd = [0u8; 8];
        ev_kbd[0] = 1 << 1;
        let key_all = [0xFFu8; 96];
        let mut abs_xy = [0u8; 8];
        abs_xy[0] = (1 << 0) | (1 << 1);
        assert!(!is_gamepad_capabilities(&ev_kbd, &key_all, &abs_xy));

        let mut ev_key_abs = [0u8; 8];
        ev_key_abs[0] = (1 << 1) | (1 << 3);
        let mut key_mouse = [0u8; 96];
        key_mouse[0x110 / 8] |= 1 << (0x110 % 8);
        assert!(!is_gamepad_capabilities(&ev_key_abs, &key_mouse, &abs_xy));

        let mut key_pad = [0u8; 96];
        key_pad[0x130 / 8] |= 1 << (0x130 % 8);
        assert!(is_gamepad_capabilities(&ev_key_abs, &key_pad, &abs_xy));

        let mut key_joy = [0u8; 96];
        key_joy[0x120 / 8] |= 1 << (0x120 % 8);
        assert!(is_gamepad_capabilities(&ev_key_abs, &key_joy, &abs_xy));
    }

    #[test]
    fn evdev_hub_disconnect_on_enodev_and_eio_clears_slot() {
        assert!(!is_disconnect_errno(11));
        assert!(is_disconnect_errno(ERRNO_ENODEV));
        assert!(is_disconnect_errno(ERRNO_EIO));

        let Ok(null_file) = std::fs::File::open("/dev/null") else {
            panic!("open /dev/null failed");
        };
        let mut slot = Some(EvdevDevice::dummy_for_test(null_file, "/dev/null", 0));
        assert!(!disconnect_evdev_slot(&mut slot, 11));
        assert!(slot.is_some());
        assert!(disconnect_evdev_slot(&mut slot, ERRNO_ENODEV));
        assert!(slot.is_none());
    }

    #[test]
    fn evdev_hub_inotify_hotplug_detects_new_file_without_polling_scan() {
        let dir = std::env::temp_dir().join(format!("evdev-hub-inotify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        assert!(!hub.drain_inotify());
        let marker = dir.join("event999");
        let Ok(()) = std::fs::write(&marker, b"") else {
            panic!("create event file failed");
        };
        assert!(hub.drain_inotify());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hub_key_bits_and_handle_wrap_have_no_collisions() {
        assert_ne!(
            evdev_key_to_generic_bit(0x130),
            evdev_key_to_generic_bit(0x120)
        );
        assert_eq!(evdev_key_to_generic_bit(0x223), None);

        let dir = std::env::temp_dir().join(format!("evdev-hub-wrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        hub.next_hid_handle = HID_HANDLE_END;
        let h1 = hub.allocate_next_hid_handle();
        let h2 = hub.allocate_next_hid_handle();
        assert_eq!(h1, Some(HID_HANDLE_END));
        assert_eq!(h2, Some(HID_HANDLE_BASE));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hub_tracks_hotplug_events_and_clears_on_drain() {
        let dir = std::env::temp_dir().join(format!("evdev-hub-hp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        hub.hotplug_events.push((0, true));
        hub.hotplug_events.push((0, false));
        assert_eq!(hub.drain_hotplug_events(), vec![(0, true), (0, false)]);
        assert!(hub.drain_hotplug_events().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hid_hook_open_read_write_cancel_close_lifecycle() {
        let mut buf = [0u8; 16];
        assert!(EVDEV_HID_HOOK.open_device(br"C:\not_hid.txt", false).is_none());
        assert!(matches!(
            EVDEV_HID_HOOK.read_report(linux_host::runtime::hid_hook::HID_HANDLE_BASE + 55, &mut buf, true),
            HidReadOutcome::Disconnected
        ));
        assert!(!EVDEV_HID_HOOK.close_device(linux_host::runtime::hid_hook::HID_HANDLE_BASE + 55));
        assert!(!EVDEV_HID_HOOK.cancel_io(linux_host::runtime::hid_hook::HID_HANDLE_BASE + 55));
    }
}
