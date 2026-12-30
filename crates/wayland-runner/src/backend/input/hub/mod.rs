// Copyright (c) budicuy by dolphin developer 2026
//! Hub state input in-process: `AtomicKeyBitmap` bebas-lock, `InputHub`, dan RawInput terdiskriminasi.

use core::sync::atomic::{AtomicU8, Ordering};
use std::collections::VecDeque;

use windows_runtime::input::input_fabric::{
    FractionalAccumulator, PointerModeMachine, RawInputRegFlags,
};
use windows_runtime::input::window_types::{
    MOUSE_MOVE_RELATIVE, RIM_TYPEHID, RIM_TYPEKEYBOARD, RIM_TYPEMOUSE,
};

use crate::win32::user32::{
    RawInputDeviceLayout, RawInputHeaderLayout, RawInputMouseLayout, RawMouseLayout,
};

/// Kode perintah `GetRawInputData` untuk membaca header saja (`RID_HEADER`).
pub const RID_HEADER: u32 = 0x1000_0005;
/// Kode perintah `GetRawInputData` untuk membaca payload penuh (`RID_INPUT`).
pub const RID_INPUT: u32 = 0x1000_0003;
/// Perintah `GetRawInputDeviceInfoW`: nama path perangkat UTF-16LE (`RIDI_DEVICENAME`).
pub const RIDI_DEVICENAME: u32 = 0x2000_0007;
/// Perintah `GetRawInputDeviceInfoW`: struktur `RID_DEVICE_INFO` 32 byte (`RIDI_DEVICEINFO`).
pub const RIDI_DEVICEINFO: u32 = 0x2000_000B;
/// Perintah `GetRawInputDeviceInfoW`: data preparsed HID (`RIDI_PREPARSEDDATA`).
pub const RIDI_PREPARSEDDATA: u32 = 0x2000_0005;
/// Nilai `wParam` `WM_INPUT` saat jendela berada di latar depan (`RIM_INPUT`).
pub const RIM_INPUT: u64 = 0;
/// Nilai `wParam` `WM_INPUT` saat jendela di latar belakang dengan `RIDEV_INPUTSINK` (`RIM_INPUTSINK`).
pub const RIM_INPUTSINK: u64 = 1;
/// Handle perangkat sintetis mouse (`hDevice = 1`).
pub const RAW_DEVICE_MOUSE_HANDLE: u64 = 1;
/// Handle perangkat sintetis keyboard (`hDevice = 2`).
pub const RAW_DEVICE_KEYBOARD_HANDLE: u64 = 2;
/// Handle dasar perangkat gamepad HID (`hDevice = 0x100 + slot`).
pub const RAW_DEVICE_HID_HANDLE_BASE: u64 = 0x100;

/// DirectInputSnapshot - Snapshot delta mouse & status tombol keyboard `DIK_*` untuk `dinput8.dll`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectInputSnapshot {
    /// Akumulasi delta X mouse sejak pembacaan terakhir.
    pub mouse_dx: i32,
    /// Akumulasi delta Y mouse sejak pembacaan terakhir.
    pub mouse_dy: i32,
    /// Akumulasi delta roda gulir Z sejak pembacaan terakhir.
    pub mouse_wheel: i32,
    /// Status 8 tombol mouse (`0x80` = ditekan).
    pub mouse_buttons: [u8; 8],
    /// Tabel status 256 scancode DirectInput `DIK_*` (`0x80` = ditekan).
    pub dik_keys: [u8; 256],
}

impl Default for DirectInputSnapshot {
    fn default() -> Self {
        Self {
            mouse_dx: 0,
            mouse_dy: 0,
            mouse_wheel: 0,
            mouse_buttons: [0; 8],
            dik_keys: [0; 256],
        }
    }
}

mod raw_input;
pub use raw_input::*;


impl RawInputPacket {
    /// dw_type - Mengembalikan kode `RIM_TYPE*` untuk paket ini.
    pub const fn dw_type(&self) -> u32 {
        match self {
            Self::Mouse(_) => RIM_TYPEMOUSE,
            Self::Keyboard(_) => RIM_TYPEKEYBOARD,
            Self::Hid(_) => RIM_TYPEHID,
        }
    }

    /// byte_size - Mengembalikan ukuran `RAWINPUT` ter-align 8 byte (`48`/`40`/`48`).
    pub const fn byte_size(&self) -> u32 {
        match self {
            Self::Mouse(_) => 48,
            Self::Keyboard(_) => 40,
            Self::Hid(_) => 48,
        }
    }

    /// h_device - Mengembalikan handle perangkat asal paket.
    pub const fn h_device(&self) -> u64 {
        match self {
            Self::Mouse(_) => RAW_DEVICE_MOUSE_HANDLE,
            Self::Keyboard(_) => RAW_DEVICE_KEYBOARD_HANDLE,
            Self::Hid(pkt) => pkt.h_device,
        }
    }

    /// write_to - Menulis layout ABI `RAWINPUT` ke `dst` dengan `w_param` terisi.
    ///
    /// # Safety
    /// Pemanggil wajib memastikan `dst` non-null dan writable minimal `self.byte_size()` byte.
    pub unsafe fn write_to(&self, dst: *mut u8, w_param: u64) {
        let header = RawInputHeaderLayout {
            dw_type: self.dw_type(),
            dw_size: self.byte_size(),
            h_device: self.h_device(),
            w_param,
        };
        match *self {
            Self::Mouse(pkt) => {
                let layout = RawInputMouseLayout {
                    header,
                    mouse: RawMouseLayout {
                        us_flags: MOUSE_MOVE_RELATIVE,
                        pad0: 0,
                        us_button_flags: pkt.button_flags,
                        us_button_data: pkt.button_data,
                        ul_raw_buttons: 0,
                        l_last_x: pkt.dx,
                        l_last_y: pkt.dy,
                        ul_extra_information: 0,
                    },
                };
                // SAFETY: Kontrak pemanggil menjamin `dst` writable 48 byte.
                unsafe { dst.cast::<RawInputMouseLayout>().write_unaligned(layout) };
            }
            Self::Keyboard(pkt) => {
                let layout = RawInputKeyboardLayout {
                    header,
                    keyboard: RawKeyboardLayout {
                        make_code: pkt.make_code,
                        flags: pkt.flags,
                        reserved: 0,
                        vkey: pkt.vkey,
                        message: pkt.message,
                        extra_information: pkt.extra_info,
                    },
                };
                // SAFETY: Kontrak pemanggil menjamin `dst` writable 40 byte.
                unsafe { dst.cast::<RawInputKeyboardLayout>().write_unaligned(layout) };
            }
            Self::Hid(pkt) => {
                let layout = RawInputHidLayout {
                    header,
                    dw_size_hid: 16,
                    dw_count: 1,
                    data: pkt.report,
                };
                // SAFETY: Kontrak pemanggil menjamin `dst` writable 48 byte.
                unsafe { dst.cast::<RawInputHidLayout>().write_unaligned(layout) };
            }
        }
    }
}

/// AtomicKeyBitmap - Tabel status 256 virtual-key bebas-lock untuk hot-path `GetAsyncKeyState`/`GetKeyState`.
pub struct AtomicKeyBitmap {
    bytes: [AtomicU8; 256],
}

impl AtomicKeyBitmap {
    /// new - Membuat bitmap tombol baru dengan seluruh tombol dilepas.
    pub const fn new() -> Self {
        Self {
            bytes: [const { AtomicU8::new(0) }; 256],
        }
    }

    /// set_vk - Memperbarui bit tekan (0x80) dan bit toggle (0x01) untuk lock keys (`VK_CAPITAL`/`VK_NUMLOCK`/`VK_SCROLL`).
    #[cfg(test)]
    pub fn set_vk(&self, vk: u8, pressed: bool) {
        let slot = &self.bytes[usize::from(vk)];
        let is_lock = matches!(vk, 0x14 | 0x90 | 0x91);
        let cur = slot.load(Ordering::Relaxed);
        let mut next = cur;
        if is_lock && pressed && (cur & 0x80) == 0 {
            next ^= 0x01;
        } else if !is_lock && pressed && (cur & 0x80) == 0 {
            next |= 0x01;
        }
        if pressed {
            next |= 0x80;
        } else {
            next &= !0x80;
        }
        slot.store(next, Ordering::Release);
    }

    /// sync_byte - Menyinkronkan satu byte status tombol (`0x80` tekan, `0x01` toggle) dalam satu store atomik.
    ///
    /// # Parameters
    /// - `vk`: Virtual key (`0..=255`).
    /// - `byte`: Snapshot byte status tombol target.
    pub fn sync_byte(&self, vk: u8, byte: u8) {
        self.bytes[usize::from(vk)].store(byte, Ordering::Release);
    }

    /// is_down - `true` jika tombol `vk` sedang ditekan.
    pub fn is_down(&self, vk: u8) -> bool {
        (self.bytes[usize::from(vk)].load(Ordering::Acquire) & 0x80) != 0
    }

    /// get_async_key_state - Nilai ABI `GetAsyncKeyState(vk)` bebas-lock.
    pub fn get_async_key_state(&self, vk: u8) -> i16 {
        let byte = self.bytes[usize::from(vk)].load(Ordering::Acquire);
        if (byte & 0x80) != 0 {
            i16::from_ne_bytes(0x8001u16.to_ne_bytes())
        } else {
            0
        }
    }

    /// get_key_state - Nilai ABI `GetKeyState(vk)` bebas-lock.
    pub fn get_key_state(&self, vk: u8) -> i16 {
        let byte = self.bytes[usize::from(vk)].load(Ordering::Acquire);
        let mut bits = 0u16;
        if (byte & 0x80) != 0 {
            bits |= 0x8000;
        }
        if (byte & 0x01) != 0 {
            bits |= 0x0001;
        }
        i16::from_ne_bytes(bits.to_ne_bytes())
    }

    /// copy_to_256 - Menyalin snapshot 256 byte ke buffer `GetKeyboardState`.
    pub fn copy_to_256(&self, dst: &mut [u8; 256]) {
        for (idx, cell) in self.bytes.iter().enumerate() {
            dst[idx] = cell.load(Ordering::Acquire);
        }
    }

    /// clear_non_locks - Melepas seluruh tombol & modifier sambil mempertahankan bit toggle Caps/Num/Scroll Lock.
    pub fn clear_non_locks(&self) {
        for (idx, cell) in self.bytes.iter().enumerate() {
            if matches!(idx, 0x14 | 0x90 | 0x91) {
                let cur = cell.load(Ordering::Relaxed);
                cell.store(cur & 0x01, Ordering::Release);
            } else {
                cell.store(0, Ordering::Release);
            }
        }
    }
}

/// InputHub - Pusat state pointer FSM, registrasi RawInput, dan antrean `HRAWINPUT`/`GetRawInputBuffer`.
pub struct InputHub {
    /// Mesin state `Free`/`Confined`/`Locked` + visibilitas kursor OS.
    pub pointer_fsm: PointerModeMachine,
    /// Akumulator fraksional sub-pixel untuk delta relatif.
    pub rel_acc: FractionalAccumulator,
    /// Flag registrasi RawInput mouse (`usage_page=1, usage=2`).
    pub mouse_reg: RawInputRegFlags,
    /// `hwndTarget` aktif untuk registrasi RawInput mouse (`0` = fokus aktif).
    pub mouse_target_hwnd: u64,
    /// Flag registrasi RawInput keyboard (`usage_page=1, usage=6`).
    pub kbd_reg: RawInputRegFlags,
    /// `hwndTarget` aktif untuk registrasi RawInput keyboard (`0` = fokus aktif).
    pub kbd_target_hwnd: u64,
    /// Flag registrasi RawInput gamepad/joystick HID (`usage_page=1, usage=4|5`).
    pub hid_reg: RawInputRegFlags,
    /// `hwndTarget` aktif untuk registrasi RawInput HID (`0` = fokus aktif).
    pub hid_target_hwnd: u64,
    /// Store non-destruktif `(hraw, w_param, packet)` untuk pembacaan ulang `GetRawInputData`.
    pub raw_input_store: VecDeque<(u64, u64, RawInputPacket)>,
    next_raw_input_handle: u64,
    /// Antrean FIFO `(w_param, packet)` untuk `GetRawInputBuffer` berstride variabel 8-byte aligned.
    pub raw_buffer_queue: VecDeque<(u64, RawInputPacket)>,
    /// Status `SwapMouseButton` (tukar tombol kiri/kanan).
    pub swap_mouse_buttons: bool,
    /// Akumulator delta mouse X untuk snapshot DirectInput 8.
    pub dinput_dx: i32,
    /// Akumulator delta mouse Y untuk snapshot DirectInput 8.
    pub dinput_dy: i32,
    /// Akumulator delta roda gulir Z untuk snapshot DirectInput 8.
    pub dinput_wheel: i32,
}

impl InputHub {
    /// new - Membuat `InputHub` baru dalam kondisi awal bersih.
    pub fn new() -> Self {
        Self {
            pointer_fsm: PointerModeMachine::new(),
            rel_acc: FractionalAccumulator::new(),
            mouse_reg: RawInputRegFlags::default(),
            mouse_target_hwnd: 0,
            kbd_reg: RawInputRegFlags::default(),
            kbd_target_hwnd: 0,
            hid_reg: RawInputRegFlags::default(),
            hid_target_hwnd: 0,
            raw_input_store: VecDeque::with_capacity(256),
            next_raw_input_handle: 1,
            raw_buffer_queue: VecDeque::with_capacity(64),
            swap_mouse_buttons: false,
            dinput_dx: 0,
            dinput_dy: 0,
            dinput_wheel: 0,
        }
    }

    /// record_dinput_mouse_delta - Menambahkan delta gerak mouse untuk pembacaan DirectInput 8.
    pub fn record_dinput_mouse_delta(&mut self, dx: i32, dy: i32) {
        self.dinput_dx = self.dinput_dx.saturating_add(dx);
        self.dinput_dy = self.dinput_dy.saturating_add(dy);
    }

    /// record_dinput_wheel - Menambahkan delta roda gulir untuk pembacaan DirectInput 8.
    pub fn record_dinput_wheel(&mut self, delta: i32) {
        self.dinput_wheel = self.dinput_wheel.saturating_add(delta);
    }

    /// take_dinput_snapshot - Mengambil dan mengonsumsi delta mouse serta memetakan `kbd_bytes` ke `DIK_*`.
    pub fn take_dinput_snapshot(&mut self, kbd_bytes: &[u8; 256]) -> DirectInputSnapshot {
        let mut mouse_buttons = [0u8; 8];
        for (dst_idx, vk_idx) in [0x01usize, 0x02, 0x04, 0x05, 0x06].iter().enumerate() {
            if (kbd_bytes[*vk_idx] & 0x80) != 0 {
                mouse_buttons[dst_idx] = 0x80;
            }
        }
        let mut dik_keys = [0u8; 256];
        for (vk, &byte) in kbd_bytes.iter().enumerate() {
            if (byte & 0x80) != 0
                && let Ok(vk_u8) = u8::try_from(vk)
                && let Some(dik) = vk_to_dik(vk_u8)
            {
                dik_keys[usize::from(dik)] = 0x80;
            }
        }
        let snap = DirectInputSnapshot {
            mouse_dx: self.dinput_dx,
            mouse_dy: self.dinput_dy,
            mouse_wheel: self.dinput_wheel,
            mouse_buttons,
            dik_keys,
        };
        self.dinput_dx = 0;
        self.dinput_dy = 0;
        self.dinput_wheel = 0;
        snap
    }

    fn reg_for_packet(&self, pkt: &RawInputPacket) -> RawInputRegFlags {
        match pkt {
            RawInputPacket::Mouse(_) => self.mouse_reg,
            RawInputPacket::Keyboard(_) => self.kbd_reg,
            RawInputPacket::Hid(_) => self.hid_reg,
        }
    }

    /// target_hwnd_for_packet - Mengembalikan `hwndTarget` terdaftar untuk jenis paket ini (`0` bila mengikuti fokus).
    ///
    /// # Parameters
    /// - `pkt`: Paket RawInput yang akan dirutekan.
    pub fn target_hwnd_for_packet(&self, pkt: &RawInputPacket) -> u64 {
        match pkt {
            RawInputPacket::Mouse(_) => self.mouse_target_hwnd,
            RawInputPacket::Keyboard(_) => self.kbd_target_hwnd,
            RawInputPacket::Hid(_) => self.hid_target_hwnd,
        }
    }

    /// register_raw_devices - Memproses array `RAWINPUTDEVICE` dan memperbarui flag serta `hwndTarget` per jenis perangkat.
    pub fn register_raw_devices(&mut self, devices: &[RawInputDeviceLayout]) -> i32 {
        if devices.is_empty() {
            return 0;
        }
        for dev in devices {
            if dev.us_usage_page != 1 {
                continue;
            }
            let next_target = if (dev.dw_flags & RawInputRegFlags::RIDEV_REMOVE) != 0 {
                0
            } else {
                dev.hwnd_target
            };
            match dev.us_usage {
                2 => {
                    self.mouse_reg.apply_flags(dev.dw_flags);
                    self.mouse_target_hwnd = next_target;
                }
                6 => {
                    self.kbd_reg.apply_flags(dev.dw_flags);
                    self.kbd_target_hwnd = next_target;
                }
                4 | 5 => {
                    self.hid_reg.apply_flags(dev.dw_flags);
                    self.hid_target_hwnd = next_target;
                }
                0 if (dev.dw_flags & RawInputRegFlags::RIDEV_PAGEONLY) != 0 => {
                    self.hid_reg.apply_flags(dev.dw_flags);
                    self.hid_target_hwnd = next_target;
                }
                _ => {}
            }
        }
        1
    }

    /// push_raw_packet - Mencatat paket ke `HRAWINPUT` store & `raw_buffer_queue` bila terdaftar.
    /// Mengembalikan `Some((hraw, w_param))` jika `WM_INPUT` harus dikirim ke jendela target.
    pub fn push_raw_packet(&mut self, pkt: RawInputPacket, focused: bool) -> Option<(u64, u64)> {
        let reg = self.reg_for_packet(&pkt);
        if !reg.is_registered() {
            return None;
        }
        if !focused && !reg.wants_inputsink() {
            return None;
        }
        let wp = if focused { RIM_INPUT } else { RIM_INPUTSINK };
        let hraw = self.next_raw_input_handle;
        let next = hraw.wrapping_add(1);
        self.next_raw_input_handle = if next == 0 { 1 } else { next };
        if self.raw_input_store.len() >= MAX_RAW_INPUT_STORE {
            let _ = self.raw_input_store.pop_front();
        }
        self.raw_input_store.push_back((hraw, wp, pkt));
        if self.raw_buffer_queue.len() >= MAX_RAW_BUFFER_QUEUE {
            let _ = self.raw_buffer_queue.pop_front();
        }
        self.raw_buffer_queue.push_back((wp, pkt));
        Some((hraw, wp))
    }

    /// read_raw_input_data - Implementasi ABI `GetRawInputData` berbasis lookup non-destruktif.
    pub fn read_raw_input_data(
        &self,
        hraw: u64,
        command: u32,
        data: *mut u8,
        size: *mut u32,
    ) -> u32 {
        if size.is_null() {
            linux_host::set_last_error_code(ERROR_INVALID_PARAMETER);
            return u32::MAX;
        }
        let found = self
            .raw_input_store
            .iter()
            .rev()
            .find_map(|&(h, wp, pkt)| if h == hraw { Some((wp, pkt)) } else { None });
        let hdr_size = u32::try_from(core::mem::size_of::<RawInputHeaderLayout>()).unwrap_or(24);
        if command == RID_HEADER {
            let (wp, total_sz, dw_type, h_dev) = found.map_or(
                (0u64, 48u32, RIM_TYPEMOUSE, RAW_DEVICE_MOUSE_HANDLE),
                |(w, p)| (w, p.byte_size(), p.dw_type(), p.h_device()),
            );
            if data.is_null() {
                // SAFETY: `size` non-null dan writable 4 byte.
                unsafe { size.write(hdr_size) };
                return 0;
            }
            // SAFETY: `size` non-null dan readable 4 byte.
            let cap = unsafe { size.read() };
            if cap < hdr_size {
                // SAFETY: `size` non-null dan writable 4 byte.
                unsafe { size.write(hdr_size) };
                linux_host::set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
                return u32::MAX;
            }
            let hdr = RawInputHeaderLayout {
                dw_type,
                dw_size: total_sz,
                h_device: h_dev,
                w_param: wp,
            };
            // SAFETY: `data` non-null dengan kapasitas `cap >= 24`.
            unsafe { data.cast::<RawInputHeaderLayout>().write_unaligned(hdr) };
            // SAFETY: `size` non-null dan writable 4 byte.
            unsafe { size.write(hdr_size) };
            return hdr_size;
        }
        if command != RID_INPUT {
            // SAFETY: `size` non-null dan writable 4 byte.
            unsafe { size.write(0) };
            return 0;
        }
        let Some((wp, pkt)) = found else {
            if data.is_null() {
                // SAFETY: `size` non-null dan writable 4 byte.
                unsafe { size.write(48) };
                return 0;
            }
            // SAFETY: `size` non-null dan writable 4 byte.
            unsafe { size.write(0) };
            linux_host::set_last_error_code(ERROR_INVALID_HANDLE);
            return u32::MAX;
        };
        let needed = pkt.byte_size();
        if data.is_null() {
            // SAFETY: `size` non-null dan writable 4 byte.
            unsafe { size.write(needed) };
            return 0;
        }
        // SAFETY: `size` non-null dan readable 4 byte.
        let cap = unsafe { size.read() };
        if cap < needed {
            // SAFETY: `size` non-null dan writable 4 byte.
            unsafe { size.write(needed) };
            linux_host::set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
            return u32::MAX;
        }
        // SAFETY: `data` non-null dengan kapasitas `cap >= needed`.
        unsafe { pkt.write_to(data, wp) };
        // SAFETY: `size` non-null dan writable 4 byte.
        unsafe { size.write(needed) };
        needed
    }

    fn drain_raw_input_buffer_checked(
        &mut self,
        data: *mut u8,
        size: *mut u32,
        hdr: u32,
    ) -> Result<u32, u32> {
        let hdr_size = u32::try_from(core::mem::size_of::<RawInputHeaderLayout>()).unwrap_or(24);
        if size.is_null() || hdr != hdr_size {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let next_needed = self
            .raw_buffer_queue
            .front()
            .map_or(48u32, |(_, p)| p.byte_size());
        if data.is_null() {
            // SAFETY: `size` non-null dan writable 4 byte.
            unsafe { size.write(next_needed) };
            return Ok(0);
        }
        // SAFETY: `size` non-null dan readable 4 byte.
        let cap = unsafe { size.read() };
        if cap < next_needed {
            // SAFETY: `size` non-null dan writable 4 byte.
            unsafe { size.write(next_needed) };
            return Err(ERROR_INSUFFICIENT_BUFFER);
        }
        let mut offset = 0usize;
        let cap_usize = usize::try_from(cap).unwrap_or(0);
        let mut written = 0u32;
        while let Some((wp, pkt)) = self.raw_buffer_queue.front().copied() {
            let entry_sz = usize::try_from(pkt.byte_size()).unwrap_or(0);
            let aligned_sz = (entry_sz.saturating_add(7)) & !7usize;
            if offset.saturating_add(entry_sz) > cap_usize {
                break;
            }
            let _ = self.raw_buffer_queue.pop_front();
            // SAFETY: `data` non-null dan `offset + entry_sz <= cap_usize`.
            unsafe { pkt.write_to(data.add(offset), wp) };
            offset = offset.saturating_add(aligned_sz);
            written = written.saturating_add(1);
        }
        Ok(written)
    }

    /// drain_raw_input_buffer - Implementasi ABI `GetRawInputBuffer` berstride variabel 8-byte aligned.
    pub fn drain_raw_input_buffer(&mut self, data: *mut u8, size: *mut u32, hdr: u32) -> u32 {
        match self.drain_raw_input_buffer_checked(data, size, hdr) {
            Ok(n) => n,
            Err(err) => {
                linux_host::set_last_error_code(err);
                u32::MAX
            }
        }
    }

    /// enumerate_raw_devices - Implementasi ABI `GetRawInputDeviceList` (Mouse, Keyboard, dan HID aktif).
    pub fn enumerate_raw_devices(
        &self,
        list: *mut RawDeviceListEntryLayout,
        count: *mut u32,
        cb_size: u32,
        hid_devs: &[(u64, u16, u16)],
    ) -> u32 {
        let entry_sz = u32::try_from(core::mem::size_of::<RawDeviceListEntryLayout>()).unwrap_or(16);
        if count.is_null() || cb_size != entry_sz {
            linux_host::set_last_error_code(ERROR_INVALID_PARAMETER);
            return u32::MAX;
        }
        let total_usize = 2usize.saturating_add(hid_devs.len());
        let total = u32::try_from(total_usize).unwrap_or(u32::MAX);
        if list.is_null() {
            // SAFETY: `count` non-null dan writable 4 byte.
            unsafe { count.write(total) };
            return 0;
        }
        // SAFETY: `count` non-null dan readable 4 byte.
        let cap = unsafe { count.read() };
        if cap < total {
            // SAFETY: `count` non-null dan writable 4 byte.
            unsafe { count.write(total) };
            linux_host::set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
            return u32::MAX;
        }
        // SAFETY: `list` non-null dan berkapasitas minimal `total` entri.
        unsafe {
            list.add(0).write(RawDeviceListEntryLayout {
                h_device: RAW_DEVICE_MOUSE_HANDLE,
                dw_type: RIM_TYPEMOUSE,
                pad0: 0,
            });
            list.add(1).write(RawDeviceListEntryLayout {
                h_device: RAW_DEVICE_KEYBOARD_HANDLE,
                dw_type: RIM_TYPEKEYBOARD,
                pad0: 0,
            });
            for (idx, &(h_dev, _, _)) in hid_devs.iter().enumerate() {
                list.add(2 + idx).write(RawDeviceListEntryLayout {
                    h_device: h_dev,
                    dw_type: RIM_TYPEHID,
                    pad0: 0,
                });
            }
        }
        total
    }

    /// get_raw_device_info_w - Implementasi ABI `GetRawInputDeviceInfoW` (`RIDI_DEVICENAME`/`RIDI_DEVICEINFO`/`RIDI_PREPARSEDDATA`).
    pub fn get_raw_device_info_w(
        &self,
        h_device: u64,
        command: u32,
        data: *mut u8,
        size: *mut u32,
        hid_devs: &[(u64, u16, u16)],
    ) -> u32 {
        if size.is_null() {
            linux_host::set_last_error_code(ERROR_INVALID_PARAMETER);
            return u32::MAX;
        }
        let hid_match = hid_devs.iter().copied().find(|&(h, _, _)| h == h_device);
        match command {
            RIDI_DEVICENAME => {
                let name = match h_device {
                    RAW_DEVICE_MOUSE_HANDLE => "\\\\?\\HID#VID_0000&PID_0001#MOUSE".to_string(),
                    RAW_DEVICE_KEYBOARD_HANDLE => "\\\\?\\HID#VID_0000&PID_0002#KEYBOARD".to_string(),
                    _ => match hid_match {
                        Some((h, vid, pid)) => {
                            if let Some(slot) = h.checked_sub(RAW_DEVICE_HID_HANDLE_BASE)
                                && let Ok(slot_idx) = usize::try_from(slot)
                            {
                                let mut pbuf = [0u8; 128];
                                let n = windows_runtime::input::hid_gamepad::format_hid_device_path(
                                    slot_idx,
                                    &mut pbuf,
                                );
                                String::from_utf8_lossy(&pbuf[..n]).into_owned()
                            } else {
                                format!("\\\\?\\HID#VID_{vid:04X}&PID_{pid:04X}#SLOT_{h:X}")
                            }
                        }
                        None => {
                            linux_host::set_last_error_code(ERROR_INVALID_HANDLE);
                            return u32::MAX;
                        }
                    },
                };
                let mut utf16 = windows_runtime::utf8_to_utf16le(&name);
                utf16.push(0);
                let needed_chars = u32::try_from(utf16.len()).unwrap_or(0);
                if data.is_null() {
                    // SAFETY: `size` non-null dan writable 4 byte.
                    unsafe { size.write(needed_chars) };
                    return 0;
                }
                // SAFETY: `size` non-null dan readable 4 byte.
                let cap_chars = unsafe { size.read() };
                if cap_chars < needed_chars {
                    // SAFETY: `size` non-null dan writable 4 byte.
                    unsafe { size.write(needed_chars) };
                    linux_host::set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
                    return u32::MAX;
                }
                // SAFETY: `data` non-null dan berkapasitas minimal `needed_chars` unit `u16`.
                unsafe {
                    core::ptr::copy_nonoverlapping(utf16.as_ptr(), data.cast::<u16>(), utf16.len());
                    size.write(needed_chars);
                }
                needed_chars
            }
            RIDI_DEVICEINFO => {
                let info = match h_device {
                    RAW_DEVICE_MOUSE_HANDLE => RidDeviceInfoLayout {
                        cb_size: 32,
                        dw_type: RIM_TYPEMOUSE,
                        payload: [1, 5, 1000, 1, 0, 0],
                    },
                    RAW_DEVICE_KEYBOARD_HANDLE => RidDeviceInfoLayout {
                        cb_size: 32,
                        dw_type: RIM_TYPEKEYBOARD,
                        payload: [4, 0, 1, 12, 3, 104],
                    },
                    _ => match hid_match {
                        Some((_, vid, pid)) => RidDeviceInfoLayout {
                            cb_size: 32,
                            dw_type: RIM_TYPEHID,
                            payload: [
                                u32::from(vid),
                                u32::from(pid),
                                0x0100,
                                (0x0005u32 << 16) | 0x0001u32,
                                0,
                                0,
                            ],
                        },
                        None => {
                            linux_host::set_last_error_code(ERROR_INVALID_HANDLE);
                            return u32::MAX;
                        }
                    },
                };
                if data.is_null() {
                    // SAFETY: `size` non-null dan writable 4 byte.
                    unsafe { size.write(32) };
                    return 0;
                }
                // SAFETY: `size` non-null dan readable 4 byte.
                let cap = unsafe { size.read() };
                if cap < 32 {
                    // SAFETY: `size` non-null dan writable 4 byte.
                    unsafe { size.write(32) };
                    linux_host::set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
                    return u32::MAX;
                }
                // SAFETY: `data` non-null dan berkapasitas minimal 32 byte.
                unsafe {
                    data.cast::<RidDeviceInfoLayout>().write_unaligned(info);
                    size.write(32);
                }
                32
            }
            RIDI_PREPARSEDDATA => {
                if let Some((h_dev, _, _)) = hid_match {
                    let slot = usize::try_from(h_dev.saturating_sub(RAW_DEVICE_HID_HANDLE_BASE))
                        .unwrap_or(0);
                    let desc =
                        windows_runtime::input::hid_gamepad::HidPreparsedDescriptorLayout::new_for_slot(
                            slot,
                        );
                    let needed = u32::try_from(core::mem::size_of_val(&desc)).unwrap_or(80);
                    if data.is_null() {
                        // SAFETY: `size` non-null dan writable 4 byte.
                        unsafe { size.write(needed) };
                        return 0;
                    }
                    // SAFETY: `size` non-null dan readable 4 byte.
                    let cap = unsafe { size.read() };
                    if cap < needed {
                        // SAFETY: `size` non-null dan writable 4 byte.
                        unsafe { size.write(needed) };
                        linux_host::set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
                        return u32::MAX;
                    }
                    // SAFETY: `data` non-null dan berkapasitas minimal `needed` byte.
                    unsafe {
                        data.cast::<windows_runtime::input::hid_gamepad::HidPreparsedDescriptorLayout>()
                            .write_unaligned(desc);
                        size.write(needed);
                    }
                    crate::win32::input_api::hid::register_external_preparsed(data.addr() as u64, slot);
                    return needed;
                }
                // SAFETY: `size` non-null dan writable 4 byte.
                unsafe { size.write(0) };
                0
            }
            _ => {
                linux_host::set_last_error_code(ERROR_INVALID_PARAMETER);
                u32::MAX
            }
        }
    }
}


#[cfg(test)]
mod tests;
