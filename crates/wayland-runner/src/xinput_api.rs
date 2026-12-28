// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `xinput1_4.dll` (plus alias `xinput1_3.dll` dan `xinput9_1_0.dll`) berbasis Linux `evdev`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::nt_types::ModuleHandle;
use windows_runtime::xinput_types::{
    AxisPolarity, BATTERY_LEVEL_FULL, BATTERY_TYPE_WIRED, ERROR_DEVICE_NOT_CONNECTED, ERROR_EMPTY,
    ERROR_SUCCESS, EvdevAxisRange, GamepadButtonState, GuideButtonMask, XINPUT_DEVSUBTYPE_GAMEPAD,
    XINPUT_DEVTYPE_GAMEPAD, XINPUT_MAX_USERS, XInputBatteryInfoLayout, XInputCapabilitiesLayout,
    XInputGamepadLayout, XInputStateLayout, XInputVibrationLayout, normalize_axis_i16,
    normalize_trigger_u8,
};

/// Handle sintetis modul builtin `xinput1_4.dll` (dibagikan oleh alias `1_3` & `9_1_0`).
pub const BUILTIN_XINPUT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001D);

const ERROR_BAD_ARGUMENTS: u32 = 160;
const O_NONBLOCK: i32 = 0x800;
const ERRNO_EIO: i32 = 5;
const ERRNO_ENODEV: i32 = 19;

// Konstanta Linux `evdev` terverifikasi terhadap `/usr/include/linux/input.h`.
const EV_KEY: u16 = 1;
const EV_ABS: u16 = 3;
const EV_FF: u16 = 21;
const FF_RUMBLE: u16 = 0x50;

const BTN_SOUTH: usize = 0x130;
const ABS_X: usize = 0;
const ABS_Y: usize = 1;
const ABS_Z: usize = 2;
const ABS_RX: usize = 3;
const ABS_RY: usize = 4;
const ABS_RZ: usize = 5;
const ABS_HAT0X: usize = 16;
const ABS_HAT0Y: usize = 17;

const EVIOCGBIT_EV: u64 = 0x8008_4520;
const EVIOCGBIT_KEY: u64 = 0x8060_4521;
const EVIOCGBIT_ABS: u64 = 0x8008_4523;
const EVIOCGBIT_FF: u64 = 0x8010_4535;
const EVIOCGABS_BASE: u64 = 0x8018_4540;
const EVIOCSFF: u64 = 0x4030_4580;
const EVIOCRMFF: u64 = 0x4004_4581;

const RESCAN_INTERVAL: Duration = Duration::from_secs(2);

unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

/// InputEventLayout - Representasi ABI `struct input_event` Linux x86_64 (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct InputEventLayout {
    tv_sec: i64,
    tv_usec: i64,
    event_type: u16,
    code: u16,
    value: i32,
}

const _: () = assert!(core::mem::size_of::<InputEventLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(InputEventLayout, event_type) == 16);
const _: () = assert!(core::mem::offset_of!(InputEventLayout, code) == 18);
const _: () = assert!(core::mem::offset_of!(InputEventLayout, value) == 20);

/// InputAbsInfoLayout - Representasi ABI `struct input_absinfo` Linux (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct InputAbsInfoLayout {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

const _: () = assert!(core::mem::size_of::<InputAbsInfoLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(InputAbsInfoLayout, minimum) == 4);
const _: () = assert!(core::mem::offset_of!(InputAbsInfoLayout, maximum) == 8);

/// FfRumbleEffectLayout - Representasi ABI `struct ff_rumble_effect` Linux (4 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FfRumbleEffectLayout {
    strong_magnitude: u16,
    weak_magnitude: u16,
}

const _: () = assert!(core::mem::size_of::<FfRumbleEffectLayout>() == 4);

/// FfEffectLayout - Representasi ABI `struct ff_effect` Linux x86_64 (48 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FfEffectLayout {
    effect_type: u16,
    id: i16,
    direction: u16,
    trigger_button: u16,
    trigger_interval: u16,
    replay_length: u16,
    replay_delay: u16,
    pad0: u16,
    u_rumble: FfRumbleEffectLayout,
    u_pad: [u8; 28],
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

fn query_abs_range(fd: i32, axis: usize) -> Option<EvdevAxisRange> {
    let mut info = InputAbsInfoLayout::default();
    let req = EVIOCGABS_BASE.checked_add(u64::try_from(axis).ok()?)?;
    // SAFETY: `info` adalah struct 24 byte valid dan writable untuk `EVIOCGABS`.
    let rc = unsafe { ioctl(fd, req, &mut info) };
    if rc < 0 {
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

struct GamepadDevice {
    file: File,
    path: PathBuf,
    writable: bool,
    supports_ff: bool,
    ff_effect_id: i16,
    ranges: AxisRanges,
    state: GamepadButtonState,
    packet_number: u32,
}

impl GamepadDevice {
    #[cfg(test)]
    fn dummy_for_test(file: File, path: &str) -> Self {
        Self {
            file,
            path: PathBuf::from(path),
            writable: false,
            supports_ff: false,
            ff_effect_id: -1,
            ranges: AxisRanges::default(),
            state: GamepadButtonState::new(),
            packet_number: 1,
        }
    }

    fn try_open(path: &Path) -> Option<Self> {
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
        if !test_bit(&ev_bits, usize::from(EV_KEY)) || !test_bit(&ev_bits, usize::from(EV_ABS)) {
            return None;
        }

        let mut key_bits = [0u8; 96];
        // SAFETY: `key_bits` berkapasitas 96 byte sesuai `EVIOCGBIT(EV_KEY, 96)`.
        if unsafe { ioctl(fd, EVIOCGBIT_KEY, key_bits.as_mut_ptr()) } < 0 {
            return None;
        }
        // Wajib punya `BTN_SOUTH` agar keyboard/mouse tidak salah dianggap gamepad.
        if !test_bit(&key_bits, BTN_SOUTH) {
            return None;
        }

        let mut abs_bits = [0u8; 8];
        // SAFETY: `abs_bits` berkapasitas 8 byte sesuai `EVIOCGBIT(EV_ABS, 8)`.
        if unsafe { ioctl(fd, EVIOCGBIT_ABS, abs_bits.as_mut_ptr()) } < 0 {
            return None;
        }
        if !test_bit(&abs_bits, ABS_X) || !test_bit(&abs_bits, ABS_Y) {
            return None;
        }

        let mut ff_bits = [0u8; 16];
        // SAFETY: `ff_bits` berkapasitas 16 byte sesuai `EVIOCGBIT(EV_FF, 16)`.
        let has_ff = test_bit(&ev_bits, usize::from(EV_FF))
            && unsafe { ioctl(fd, EVIOCGBIT_FF, ff_bits.as_mut_ptr()) } >= 0
            && test_bit(&ff_bits, usize::from(FF_RUMBLE));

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

        Some(Self {
            file,
            path: path.to_path_buf(),
            writable,
            supports_ff: has_ff,
            ff_effect_id: -1,
            ranges,
            state: GamepadButtonState::new(),
            packet_number: 1,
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
                            if self.state.apply_evdev_key(code, value != 0) {
                                changed = true;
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
                                    let diff = v != self.state.thumb_lx;
                                    self.state.thumb_lx = v;
                                    diff
                                }
                                ABS_Y => {
                                    let v = normalize_axis_i16(
                                        value,
                                        self.ranges.ly,
                                        AxisPolarity::Inverted,
                                    );
                                    let diff = v != self.state.thumb_ly;
                                    self.state.thumb_ly = v;
                                    diff
                                }
                                ABS_RX => {
                                    let v = normalize_axis_i16(
                                        value,
                                        self.ranges.rx,
                                        AxisPolarity::Normal,
                                    );
                                    let diff = v != self.state.thumb_rx;
                                    self.state.thumb_rx = v;
                                    diff
                                }
                                ABS_RY => {
                                    let v = normalize_axis_i16(
                                        value,
                                        self.ranges.ry,
                                        AxisPolarity::Inverted,
                                    );
                                    let diff = v != self.state.thumb_ry;
                                    self.state.thumb_ry = v;
                                    diff
                                }
                                ABS_Z => {
                                    let v = normalize_trigger_u8(value, self.ranges.lt);
                                    let diff = v != self.state.left_trigger;
                                    self.state.left_trigger = v;
                                    diff
                                }
                                ABS_RZ => {
                                    let v = normalize_trigger_u8(value, self.ranges.rt);
                                    let diff = v != self.state.right_trigger;
                                    self.state.right_trigger = v;
                                    diff
                                }
                                ABS_HAT0X => self.state.apply_evdev_hat_x(value),
                                ABS_HAT0Y => self.state.apply_evdev_hat_y(value),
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
                Err(err) => {
                    return Err(err.raw_os_error().unwrap_or(ERRNO_EIO));
                }
            }
        }
        if changed {
            self.packet_number = self.packet_number.wrapping_add(1);
        }
        Ok(())
    }

    fn set_vibration(&mut self, vib: XInputVibrationLayout) -> Result<(), i32> {
        if !self.writable || !self.supports_ff {
            return Ok(());
        }
        let mut effect = FfEffectLayout {
            effect_type: FF_RUMBLE,
            id: self.ff_effect_id,
            replay_length: 1000,
            u_rumble: FfRumbleEffectLayout {
                strong_magnitude: vib.w_left_motor_speed,
                weak_magnitude: vib.w_right_motor_speed,
            },
            ..FfEffectLayout::default()
        };
        let fd = self.file.as_raw_fd();
        // SAFETY: `effect` adalah struct `ff_effect` 48 byte valid dan writable untuk `EVIOCSFF`.
        if unsafe { ioctl(fd, EVIOCSFF, &mut effect) } < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == ERRNO_ENODEV || errno == ERRNO_EIO {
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
        // SAFETY: `play` adalah struct `#[repr(C)]` POD berukuran 24 byte.
        let bytes: &[u8] =
            unsafe { core::slice::from_raw_parts((&play as *const InputEventLayout).cast::<u8>(), 24) };
        if let Err(err) = self.file.write_all(bytes) {
            let errno = err.raw_os_error().unwrap_or(0);
            if errno == ERRNO_ENODEV || errno == ERRNO_EIO {
                return Err(errno);
            }
        }
        Ok(())
    }
}

impl Drop for GamepadDevice {
    fn drop(&mut self) {
        if self.writable && self.ff_effect_id >= 0 {
            let fd = self.file.as_raw_fd();
            // SAFETY: `EVIOCRMFF` menerima ID efek `c_int` yang sebelumnya dibuat `EVIOCSFF`.
            let _ = unsafe { ioctl(fd, EVIOCRMFF, i32::from(self.ff_effect_id)) };
        }
    }
}

fn disconnect_slot_if_error(slot: &mut Option<GamepadDevice>, errno: i32) -> bool {
    if slot.is_some() && (errno == ERRNO_ENODEV || errno == ERRNO_EIO) {
        *slot = None;
        return true;
    }
    false
}

struct XInputManager {
    slots: [Option<GamepadDevice>; XINPUT_MAX_USERS],
    enabled: bool,
    last_scan: Option<Instant>,
}

impl XInputManager {
    const fn new() -> Self {
        Self {
            slots: [None, None, None, None],
            enabled: true,
            last_scan: None,
        }
    }

    fn scan_directory(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            // `EACCES` atau direktori tidak ada: biarkan slot kosong tanpa panic.
            return;
        };
        let mut candidates: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with("event") {
                candidates.push(entry.path());
            }
        }
        candidates.sort();
        for path in candidates {
            if self
                .slots
                .iter()
                .any(|s| s.as_ref().is_some_and(|dev| dev.path == path))
            {
                continue;
            }
            let Some(empty_idx) = self.slots.iter().position(Option::is_none) else {
                break;
            };
            if let Some(dev) = GamepadDevice::try_open(&path) {
                self.slots[empty_idx] = Some(dev);
            }
        }
    }

    fn maybe_rescan(&mut self) {
        if self.slots.iter().all(Option::is_some) {
            return;
        }
        let now = Instant::now();
        let should_scan = match self.last_scan {
            None => true,
            Some(prev) => now.duration_since(prev) >= RESCAN_INTERVAL,
        };
        if should_scan {
            self.last_scan = Some(now);
            self.scan_directory(Path::new("/dev/input"));
        }
    }

    fn get_state(
        &mut self,
        user_index: u32,
        guide_mask: GuideButtonMask,
    ) -> Result<XInputStateLayout, u32> {
        let Ok(idx) = usize::try_from(user_index) else {
            return Err(ERROR_DEVICE_NOT_CONNECTED);
        };
        if idx >= XINPUT_MAX_USERS {
            return Err(ERROR_DEVICE_NOT_CONNECTED);
        }
        self.maybe_rescan();
        let Some(dev) = self.slots[idx].as_mut() else {
            return Err(ERROR_DEVICE_NOT_CONNECTED);
        };
        if let Err(errno) = dev.drain_events()
            && disconnect_slot_if_error(&mut self.slots[idx], errno)
        {
            return Err(ERROR_DEVICE_NOT_CONNECTED);
        }
        let Some(dev_after) = self.slots[idx].as_ref() else {
            return Err(ERROR_DEVICE_NOT_CONNECTED);
        };
        if !self.enabled {
            return Ok(XInputStateLayout {
                dw_packet_number: dev_after.packet_number,
                gamepad: XInputGamepadLayout::default(),
            });
        }
        Ok(dev_after
            .state
            .to_xinput_state(dev_after.packet_number, guide_mask))
    }

    fn set_state(&mut self, user_index: u32, vib: XInputVibrationLayout) -> u32 {
        let Ok(idx) = usize::try_from(user_index) else {
            return ERROR_DEVICE_NOT_CONNECTED;
        };
        if idx >= XINPUT_MAX_USERS {
            return ERROR_DEVICE_NOT_CONNECTED;
        }
        self.maybe_rescan();
        let Some(dev) = self.slots[idx].as_mut() else {
            return ERROR_DEVICE_NOT_CONNECTED;
        };
        if let Err(errno) = dev.set_vibration(vib)
            && disconnect_slot_if_error(&mut self.slots[idx], errno)
        {
            return ERROR_DEVICE_NOT_CONNECTED;
        }
        ERROR_SUCCESS
    }
}

static XINPUT_STATE: Mutex<XInputManager> = Mutex::new(XInputManager::new());

fn get_state_inner(
    user_index: u32,
    out_state: *mut XInputStateLayout,
    guide_mask: GuideButtonMask,
) -> u32 {
    if out_state.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(mut mgr) = XINPUT_STATE.lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    match mgr.get_state(user_index, guide_mask) {
        Ok(state) => {
            // SAFETY: Pemanggil Win64 menjamin `out_state` writable 16 byte.
            unsafe { out_state.write_unaligned(state) };
            ERROR_SUCCESS
        }
        Err(code) => code,
    }
}

extern "win64" fn xinput_get_state(user_index: u32, out_state: *mut XInputStateLayout) -> u32 {
    get_state_inner(user_index, out_state, GuideButtonMask::Standard)
}

extern "win64" fn xinput_get_state_ex(user_index: u32, out_state: *mut XInputStateLayout) -> u32 {
    get_state_inner(user_index, out_state, GuideButtonMask::IncludeGuide)
}

extern "win64" fn xinput_set_state(user_index: u32, vib_ptr: *const XInputVibrationLayout) -> u32 {
    if vib_ptr.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    // SAFETY: Pemanggil Win64 menjamin `vib_ptr` readable 4 byte.
    let vib = unsafe { vib_ptr.read_unaligned() };
    let Ok(mut mgr) = XINPUT_STATE.lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    mgr.set_state(user_index, vib)
}

extern "win64" fn xinput_get_capabilities(
    user_index: u32,
    _flags: u32,
    out_caps: *mut XInputCapabilitiesLayout,
) -> u32 {
    if out_caps.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut mgr) = XINPUT_STATE.lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    mgr.maybe_rescan();
    if mgr.slots[idx].is_none() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let caps = XInputCapabilitiesLayout {
        device_type: XINPUT_DEVTYPE_GAMEPAD,
        sub_type: XINPUT_DEVSUBTYPE_GAMEPAD,
        flags: 0,
        gamepad: XInputGamepadLayout {
            w_buttons: 0xF3FF,
            b_left_trigger: 255,
            b_right_trigger: 255,
            s_thumb_lx: -64,
            s_thumb_ly: -64,
            s_thumb_rx: -64,
            s_thumb_ry: -64,
        },
        vibration: XInputVibrationLayout {
            w_left_motor_speed: 0xFF00,
            w_right_motor_speed: 0xFF00,
        },
    };
    // SAFETY: Pemanggil Win64 menjamin `out_caps` writable 20 byte.
    unsafe { out_caps.write_unaligned(caps) };
    ERROR_SUCCESS
}

extern "win64" fn xinput_enable(enable: i32) {
    if let Ok(mut mgr) = XINPUT_STATE.lock() {
        mgr.enabled = enable != 0;
    }
}

extern "win64" fn xinput_get_battery_information(
    user_index: u32,
    _dev_type: u8,
    out_info: *mut XInputBatteryInfoLayout,
) -> u32 {
    if out_info.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut mgr) = XINPUT_STATE.lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    mgr.maybe_rescan();
    if mgr.slots[idx].is_none() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let info = XInputBatteryInfoLayout {
        battery_type: BATTERY_TYPE_WIRED,
        battery_level: BATTERY_LEVEL_FULL,
    };
    // SAFETY: Pemanggil Win64 menjamin `out_info` writable 2 byte.
    unsafe { out_info.write_unaligned(info) };
    ERROR_SUCCESS
}

extern "win64" fn xinput_get_dsound_audio_device_guids(
    user_index: u32,
    render_guid: *mut [u8; 16],
    capture_guid: *mut [u8; 16],
) -> u32 {
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut mgr) = XINPUT_STATE.lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    mgr.maybe_rescan();
    if mgr.slots[idx].is_none() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    if !render_guid.is_null() {
        // SAFETY: `GUID_NULL` 16 byte sesuai kontrak Win32.
        unsafe { render_guid.write_unaligned([0u8; 16]) };
    }
    if !capture_guid.is_null() {
        // SAFETY: `GUID_NULL` 16 byte sesuai kontrak Win32.
        unsafe { capture_guid.write_unaligned([0u8; 16]) };
    }
    ERROR_SUCCESS
}

extern "win64" fn xinput_get_keystroke(
    user_index: u32,
    _reserved: u32,
    out_keystroke: *mut u8,
) -> u32 {
    if out_keystroke.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS && user_index != 0xFF {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut mgr) = XINPUT_STATE.lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    mgr.maybe_rescan();
    let connected = if user_index == 0xFF {
        mgr.slots.iter().any(Option::is_some)
    } else {
        mgr.slots[idx].is_some()
    };
    if connected {
        ERROR_EMPTY
    } else {
        ERROR_DEVICE_NOT_CONNECTED
    }
}

/// resolve_xinput_symbol - Meresolusi simbol nama dan ordinal `xinput1_4`/`1_3`/`9_1_0`.
///
/// # Parameters
/// - `lookup`: Nama ekspor atau ordinal 16-bit (termasuk `#100` `XInputGetStateEx`).
///
/// # Returns
/// `Some(VirtualAddress)` jika didukung, selain itu `None`.
pub fn resolve_xinput_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("XInputGetState") | SymbolLookup::Ordinal(2) => {
            (xinput_get_state as *const ()).addr()
        }
        SymbolLookup::Name("XInputSetState") | SymbolLookup::Ordinal(3) => {
            (xinput_set_state as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetCapabilities") | SymbolLookup::Ordinal(4) => {
            (xinput_get_capabilities as *const ()).addr()
        }
        SymbolLookup::Name("XInputEnable") | SymbolLookup::Ordinal(5) => {
            (xinput_enable as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetBatteryInformation") | SymbolLookup::Ordinal(7) => {
            (xinput_get_battery_information as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetDSoundAudioDeviceGuids") => {
            (xinput_get_dsound_audio_device_guids as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetKeystroke") => (xinput_get_keystroke as *const ()).addr(),
        SymbolLookup::Ordinal(100) => (xinput_get_state_ex as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xinput_resolves_named_symbols_and_ordinal_100_guide_button() {
        for name in [
            "XInputGetState",
            "XInputSetState",
            "XInputGetCapabilities",
            "XInputEnable",
            "XInputGetBatteryInformation",
            "XInputGetDSoundAudioDeviceGuids",
            "XInputGetKeystroke",
        ] {
            let Some(va) = resolve_xinput_symbol(SymbolLookup::Name(name)) else {
                panic!("missing xinput symbol {name}");
            };
            assert_ne!(va.as_u64(), 0);
        }

        let Some(get_state) = resolve_xinput_symbol(SymbolLookup::Name("XInputGetState")) else {
            panic!("missing XInputGetState");
        };
        let Some(get_state_ex) = resolve_xinput_symbol(SymbolLookup::Ordinal(100)) else {
            panic!("missing ordinal #100 XInputGetStateEx");
        };
        assert_ne!(get_state.as_u64(), get_state_ex.as_u64());

        for ord in [2u16, 3, 4, 5, 7] {
            assert!(
                resolve_xinput_symbol(SymbolLookup::Ordinal(ord)).is_some(),
                "missing xinput ordinal #{ord}"
            );
        }
        assert!(resolve_xinput_symbol(SymbolLookup::Ordinal(999)).is_none());
        assert_eq!(BUILTIN_XINPUT_HANDLE.0, 0xFFFF_0000_0000_001D);
    }

    #[test]
    fn xinput_returns_not_connected_safely_for_invalid_user_and_missing_devices() {
        let mut state = XInputStateLayout::default();
        assert_eq!(xinput_get_state(4, &mut state), ERROR_DEVICE_NOT_CONNECTED);
        assert_eq!(
            xinput_get_state_ex(99, &mut state),
            ERROR_DEVICE_NOT_CONNECTED
        );
        assert_eq!(
            xinput_get_state(0, core::ptr::null_mut()),
            ERROR_BAD_ARGUMENTS
        );
        assert_eq!(
            xinput_get_state_ex(0, core::ptr::null_mut()),
            ERROR_BAD_ARGUMENTS
        );

        let mut mgr = XInputManager::new();
        mgr.scan_directory(Path::new("/nonexistent/dev/input/dir"));
        assert_eq!(
            mgr.get_state(0, GuideButtonMask::Standard),
            Err(ERROR_DEVICE_NOT_CONNECTED)
        );
        let vib = XInputVibrationLayout {
            w_left_motor_speed: 30000,
            w_right_motor_speed: 15000,
        };
        assert_eq!(xinput_set_state(4, &vib), ERROR_DEVICE_NOT_CONNECTED);
        assert_eq!(xinput_set_state(0, core::ptr::null()), ERROR_BAD_ARGUMENTS);
    }

    #[test]
    fn xinput_disconnect_cleans_slot_and_enforces_abi_sizes() {
        assert_eq!(core::mem::size_of::<InputEventLayout>(), 24);
        assert_eq!(core::mem::offset_of!(InputEventLayout, event_type), 16);
        assert_eq!(core::mem::offset_of!(InputEventLayout, code), 18);
        assert_eq!(core::mem::offset_of!(InputEventLayout, value), 20);
        assert_eq!(core::mem::size_of::<InputAbsInfoLayout>(), 24);
        assert_eq!(core::mem::size_of::<FfEffectLayout>(), 48);
        assert_eq!(core::mem::offset_of!(FfEffectLayout, u_rumble), 16);

        let mut slot: Option<GamepadDevice> = None;
        assert!(!disconnect_slot_if_error(&mut slot, ERRNO_ENODEV));
        assert!(!disconnect_slot_if_error(&mut slot, ERRNO_EIO));
        assert!(!disconnect_slot_if_error(&mut slot, 11)); // EAGAIN

        if let Ok(file) = std::fs::File::open("/dev/null") {
            slot = Some(GamepadDevice::dummy_for_test(file, "/dev/null"));
            assert!(!disconnect_slot_if_error(&mut slot, 11));
            assert!(slot.is_some());
            assert!(disconnect_slot_if_error(&mut slot, ERRNO_ENODEV));
            assert!(slot.is_none());

            let file2 = match std::fs::File::open("/dev/null") {
                Ok(f) => f,
                Err(err) => panic!("open /dev/null: {err}"),
            };
            slot = Some(GamepadDevice::dummy_for_test(file2, "/dev/null"));
            assert!(disconnect_slot_if_error(&mut slot, ERRNO_EIO));
            assert!(slot.is_none());
        }
    }
}
