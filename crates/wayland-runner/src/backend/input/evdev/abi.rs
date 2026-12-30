// Copyright (c) budicuy by dolphin developer 2026
//! Konstanta dan struktur layout ABI `evdev` Linux.

use std::ffi::{c_char, c_int};

pub const O_NONBLOCK: i32 = 0x800;
pub const IN_NONBLOCK: c_int = 0x800;
pub const IN_CLOEXEC: c_int = 0x80000;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_ATTRIB: u32 = 0x0000_0004;

pub const ERRNO_EINTR: i32 = 4;
pub const ERRNO_EIO: i32 = 5;
pub const ERRNO_ENODEV: i32 = 19;
pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;

// Konstanta Linux `evdev` terverifikasi terhadap `/usr/include/linux/input.h`.
pub const EV_KEY: u16 = 1;
pub const EV_ABS: u16 = 3;
pub const EV_FF: u16 = 21;
pub const FF_RUMBLE: u16 = 0x50;

pub const BTN_TRIGGER: usize = 0x120;
pub const BTN_SOUTH: usize = 0x130;
pub const ABS_X: usize = 0;
pub const ABS_Y: usize = 1;
pub const ABS_Z: usize = 2;
pub const ABS_RX: usize = 3;
pub const ABS_RY: usize = 4;
pub const ABS_RZ: usize = 5;
pub const ABS_HAT0X: usize = 16;
pub const ABS_HAT0Y: usize = 17;

pub const EVIOCGID: u64 = 0x8008_4502;
pub const EVIOCGNAME_128: u64 = 0x8080_4506;
pub const EVIOCGBIT_EV: u64 = 0x8008_4520;
pub const EVIOCGBIT_KEY: u64 = 0x8060_4521;
pub const EVIOCGBIT_ABS: u64 = 0x8008_4523;
pub const EVIOCGBIT_FF: u64 = 0x8010_4535;
pub const EVIOCGABS_BASE: u64 = 0x8018_4540;
pub const EVIOCSFF: u64 = 0x4030_4580;
pub const EVIOCRMFF: u64 = 0x4004_4581;

pub const MAX_HID_OPEN_HANDLES: usize = 64;
pub const SYNC_POLL_SLICE_MS: i32 = 50;

unsafe extern "C" {
    pub(super) fn dup(oldfd: c_int) -> c_int;
    pub(super) fn ioctl(fd: c_int, request: u64, ...) -> c_int;
    pub(super) fn inotify_init1(flags: c_int) -> c_int;
    pub(super) fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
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
pub(super) struct InputIdLayout {
    pub(super) bustype: u16,
    pub(super) vendor: u16,
    pub(super) product: u16,
    pub(super) version: u16,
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
