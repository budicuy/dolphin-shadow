// Copyright (c) budicuy by dolphin developer 2026
//! Tabel pemetaan tombol `evdev` -> `VK_*`, resolusi `WM_CHAR`, `MapVirtualKey`, dan `ToUnicode`.

use super::*;




use crate::backend::input::xkb::{ModifierFlags, XkbKeyText};


/// KeyMapping - Pemetaan satu tombol Linux evdev ke virtual-key Win32 dan scan code AT Set 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct KeyMapping {
    pub(super) vk: u8,
    pub(super) scan_code: u8,
    pub(super) extended: bool,
}

#[derive(Clone, Copy)]
pub(super) struct KeyTableEntry {
    pub(super) evdev: u32,
    pub(super) vk: u8,
    pub(super) scan_code: u8,
    pub(super) extended: bool,
    pub(super) unshifted: Option<u8>,
    pub(super) shifted: Option<u8>,
}

pub(super) const fn km(evdev: u32, vk: u8, scan_code: u8, extended: bool) -> KeyTableEntry {
    KeyTableEntry {
        evdev,
        vk,
        scan_code,
        extended,
        unshifted: None,
        shifted: None,
    }
}

pub(super) const fn kc(evdev: u32, vk: u8, scan_code: u8, unshifted: u8, shifted: u8) -> KeyTableEntry {
    KeyTableEntry {
        evdev,
        vk,
        scan_code,
        extended: false,
        unshifted: Some(unshifted),
        shifted: Some(shifted),
    }
}

/// KEY_MAPPINGS - Tabel tunggal Linux evdev ↔ Win32 VK ↔ AT Set 1 scan code ↔ karakter US QWERTY.
pub(super) const KEY_MAPPINGS: &[KeyTableEntry] = &[
    km(1, 0x1B, 0x01, false), // ESC
    kc(2, b'1', 0x02, b'1', b'!'),
    kc(3, b'2', 0x03, b'2', b'@'),
    kc(4, b'3', 0x04, b'3', b'#'),
    kc(5, b'4', 0x05, b'4', b'$'),
    kc(6, b'5', 0x06, b'5', b'%'),
    kc(7, b'6', 0x07, b'6', b'^'),
    kc(8, b'7', 0x08, b'7', b'&'),
    kc(9, b'8', 0x09, b'8', b'*'),
    kc(10, b'9', 0x0A, b'9', b'('),
    kc(11, b'0', 0x0B, b'0', b')'),
    kc(12, 0xBD, 0x0C, b'-', b'_'),  // VK_OEM_MINUS
    kc(13, 0xBB, 0x0D, b'=', b'+'),  // VK_OEM_PLUS
    kc(14, 0x08, 0x0E, 0x08, 0x08),  // Backspace
    kc(15, 0x09, 0x0F, b'\t', b'\t'), // Tab
    kc(16, b'Q', 0x10, b'q', b'Q'),
    kc(17, b'W', 0x11, b'w', b'W'),
    kc(18, b'E', 0x12, b'e', b'E'),
    kc(19, b'R', 0x13, b'r', b'R'),
    kc(20, b'T', 0x14, b't', b'T'),
    kc(21, b'Y', 0x15, b'y', b'Y'),
    kc(22, b'U', 0x16, b'u', b'U'),
    kc(23, b'I', 0x17, b'i', b'I'),
    kc(24, b'O', 0x18, b'o', b'O'),
    kc(25, b'P', 0x19, b'p', b'P'),
    kc(26, 0xDB, 0x1A, b'[', b'{'),  // VK_OEM_4
    kc(27, 0xDD, 0x1B, b']', b'}'),  // VK_OEM_6
    kc(28, 0x0D, 0x1C, b'\r', b'\r'), // Enter
    km(29, 0xA2, 0x1D, false),       // LCtrl (VK_LCONTROL)
    kc(30, b'A', 0x1E, b'a', b'A'),
    kc(31, b'S', 0x1F, b's', b'S'),
    kc(32, b'D', 0x20, b'd', b'D'),
    kc(33, b'F', 0x21, b'f', b'F'),
    kc(34, b'G', 0x22, b'g', b'G'),
    kc(35, b'H', 0x23, b'h', b'H'),
    kc(36, b'J', 0x24, b'j', b'J'),
    kc(37, b'K', 0x25, b'k', b'K'),
    kc(38, b'L', 0x26, b'l', b'L'),
    kc(39, 0xBA, 0x27, b';', b':'),  // VK_OEM_1
    kc(40, 0xDE, 0x28, b'\'', b'"'), // VK_OEM_7
    kc(41, 0xC0, 0x29, b'`', b'~'),  // VK_OEM_3
    km(42, 0xA0, 0x2A, false),       // LShift (VK_LSHIFT)
    kc(43, 0xDC, 0x2B, b'\\', b'|'), // VK_OEM_5
    kc(44, b'Z', 0x2C, b'z', b'Z'),
    kc(45, b'X', 0x2D, b'x', b'X'),
    kc(46, b'C', 0x2E, b'c', b'C'),
    kc(47, b'V', 0x2F, b'v', b'V'),
    kc(48, b'B', 0x30, b'b', b'B'),
    kc(49, b'N', 0x31, b'n', b'N'),
    kc(50, b'M', 0x32, b'm', b'M'),
    kc(51, 0xBC, 0x33, b',', b'<'),  // VK_OEM_COMMA
    kc(52, 0xBE, 0x34, b'.', b'>'),  // VK_OEM_PERIOD
    kc(53, 0xBF, 0x35, b'/', b'?'),  // VK_OEM_2
    km(54, 0xA1, 0x36, false),       // RShift (VK_RSHIFT)
    kc(55, 0x6A, 0x37, b'*', b'*'),  // Numpad *
    km(56, 0xA4, 0x38, false),       // LAlt (VK_LMENU)
    kc(57, 0x20, 0x39, b' ', b' '),  // Space
    km(58, 0x14, 0x3A, false),       // CapsLock
    km(59, 0x70, 0x3B, false),       // F1
    km(60, 0x71, 0x3C, false),       // F2
    km(61, 0x72, 0x3D, false),       // F3
    km(62, 0x73, 0x3E, false),       // F4
    km(63, 0x74, 0x3F, false),       // F5
    km(64, 0x75, 0x40, false),       // F6
    km(65, 0x76, 0x41, false),       // F7
    km(66, 0x77, 0x42, false),       // F8
    km(67, 0x78, 0x43, false),       // F9
    km(68, 0x79, 0x44, false),       // F10
    km(69, 0x90, 0x45, false),       // NumLock
    km(70, 0x91, 0x46, false),       // ScrollLock
    kc(71, 0x67, 0x47, b'7', b'7'),  // Numpad 7
    kc(72, 0x68, 0x48, b'8', b'8'),  // Numpad 8
    kc(73, 0x69, 0x49, b'9', b'9'),  // Numpad 9
    kc(74, 0x6D, 0x4A, b'-', b'-'),  // Numpad -
    kc(75, 0x64, 0x4B, b'4', b'4'),  // Numpad 4
    kc(76, 0x65, 0x4C, b'5', b'5'),  // Numpad 5
    kc(77, 0x66, 0x4D, b'6', b'6'),  // Numpad 6
    kc(78, 0x6B, 0x4E, b'+', b'+'),  // Numpad +
    kc(79, 0x61, 0x4F, b'1', b'1'),  // Numpad 1
    kc(80, 0x62, 0x50, b'2', b'2'),  // Numpad 2
    kc(81, 0x63, 0x51, b'3', b'3'),  // Numpad 3
    kc(82, 0x60, 0x52, b'0', b'0'),  // Numpad 0
    kc(83, 0x6E, 0x53, b'.', b'.'),  // Numpad .
    kc(86, 0xE2, 0x56, b'\\', b'|'), // ISO 102nd (VK_OEM_102)
    km(87, 0x7A, 0x57, false),       // F11
    km(88, 0x7B, 0x58, false),       // F12
    kc(96, 0x0D, 0x1C, b'\r', b'\r'), // Numpad Enter (extended)
    km(97, 0xA3, 0x1D, true),        // RCtrl (VK_RCONTROL)
    kc(98, 0x6F, 0x35, b'/', b'/'),  // Numpad /
    km(100, 0xA5, 0x38, true),       // RAlt (VK_RMENU)
    km(102, 0x24, 0x47, true),       // Home
    km(103, 0x26, 0x48, true),       // Up
    km(104, 0x21, 0x49, true),       // PageUp
    km(105, 0x25, 0x4B, true),       // Left
    km(106, 0x27, 0x4D, true),       // Right
    km(107, 0x23, 0x4F, true),       // End
    km(108, 0x28, 0x50, true),       // Down
    km(109, 0x22, 0x51, true),       // PageDown
    km(110, 0x2D, 0x52, true),       // Insert
    km(111, 0x2E, 0x53, true),       // Delete
    km(125, 0x5B, 0x5B, true),       // LWin
    km(126, 0x5C, 0x5C, true),       // RWin
];

pub(super) fn evdev_to_key_mapping(key: u32) -> Option<KeyMapping> {
    let entry = KEY_MAPPINGS.iter().find(|e| e.evdev == key)?;
    let extended = entry.extended || matches!(key, 96 | 98);
    Some(KeyMapping {
        vk: entry.vk,
        scan_code: entry.scan_code,
        extended,
    })
}

pub(super) fn build_key_lparam(scan_code: u8, extended: bool, pressed: bool, prev_down: bool) -> i64 {
    let mut bits = 1u32 | (u32::from(scan_code) << 16);
    if extended {
        bits |= 1 << 24;
    }
    if prev_down || !pressed {
        bits |= 1 << 30;
    }
    if !pressed {
        bits |= 1 << 31;
    }
    i64::from(bits)
}

pub(super) fn us_qwerty_char_for_entry(
    entry: &KeyTableEntry,
    shift: bool,
    caps_lock: bool,
    num_lock: bool,
) -> Option<u32> {
    let (lo, hi) = (entry.unshifted?, entry.shifted?);
    let ch = if entry.vk.is_ascii_uppercase() {
        if shift ^ caps_lock { hi } else { lo }
    } else if matches!(entry.vk, 0x60..=0x69 | 0x6E) {
        if num_lock ^ shift {
            lo
        } else {
            return None;
        }
    } else if shift {
        hi
    } else {
        lo
    };
    Some(u32::from(ch))
}

pub(super) fn ctrl_control_char(vk: u8) -> Option<u32> {
    match vk {
        b'A'..=b'Z' => Some(u32::from(vk - 0x40)),
        0xDB => Some(0x1B), // Ctrl + [
        0xDC => Some(0x1C), // Ctrl + \
        0xDD => Some(0x1D), // Ctrl + ]
        b'6' => Some(0x1E), // Ctrl + 6
        0xBD => Some(0x1F), // Ctrl + -
        _ => None,
    }
}

pub(super) fn resolve_wm_char(
    vk: u8,
    evdev_key: u32,
    key_text: XkbKeyText,
    mods: ModifierFlags,
) -> Option<u32> {
    // Ctrl tanpa Alt menghasilkan karakter kontrol (mis. Ctrl+A -> 0x01).
    // Pada layout non-US (mis. AZERTY), hormati karakter kontrol dari XKB bila `cp < 0x20`.
    // Saat Ctrl+Alt bersama (AltGr di layout Eropa), lanjutkan ke karakter teks XKB.
    if mods.ctrl && !mods.alt {
        if let XkbKeyText::Char(cp) = key_text
            && cp < 0x20
        {
            return Some(cp);
        }
        return ctrl_control_char(vk);
    }
    if mods.alt && !mods.ctrl {
        return None;
    }
    match key_text {
        XkbKeyText::Char(cp) => Some(cp),
        XkbKeyText::NoChar => None,
        XkbKeyText::NoKeymap => {
            let entry = KEY_MAPPINGS.iter().find(|e| e.evdev == evdev_key)?;
            us_qwerty_char_for_entry(entry, mods.shift, mods.caps_lock, mods.num_lock)
        }
    }
}

pub(super) fn generic_modifier_vk(vk: u8) -> u8 {
    match vk {
        0xA0 | 0xA1 => 0x10,
        0xA2 | 0xA3 => 0x11,
        0xA4 | 0xA5 => 0x12,
        other => other,
    }
}

#[cfg(test)]
pub(super) fn key_state_from_byte(byte: u8) -> i16 {
    let mut bits = 0u16;
    if (byte & 0x80) != 0 {
        bits |= 0x8000;
    }
    if (byte & 0x01) != 0 {
        bits |= 0x0001;
    }
    i16::from_ne_bytes(bits.to_ne_bytes())
}

pub(super) fn set_single_vk(state: &mut User32State, vk: u8, pressed: bool) {
    let idx = usize::from(vk);
    let is_lock = matches!(vk, 0x14 | 0x90 | 0x91);
    if is_lock && pressed && (state.kbd_bytes[idx] & 0x80) == 0 {
        state.kbd_bytes[idx] ^= 0x01;
    }
    if pressed {
        state.kbd_bytes[idx] |= 0x80;
    } else {
        state.kbd_bytes[idx] &= !0x80;
    }
    state.key_state.set_key(vk, pressed);
}

pub(super) fn set_vk_pressed(state: &mut User32State, vk: u8, pressed: bool) {
    set_single_vk(state, vk, pressed);
    match vk {
        0xA0 | 0xA1 => {
            let down = (state.kbd_bytes[0xA0] & 0x80) != 0 || (state.kbd_bytes[0xA1] & 0x80) != 0;
            set_single_vk(state, 0x10, down);
            state.modifiers.shift = down;
        }
        0xA2 | 0xA3 => {
            let down = (state.kbd_bytes[0xA2] & 0x80) != 0 || (state.kbd_bytes[0xA3] & 0x80) != 0;
            set_single_vk(state, 0x11, down);
            state.modifiers.ctrl = down;
        }
        0xA4 | 0xA5 => {
            let down = (state.kbd_bytes[0xA4] & 0x80) != 0 || (state.kbd_bytes[0xA5] & 0x80) != 0;
            set_single_vk(state, 0x12, down);
            state.modifiers.alt = down;
        }
        0x14 => state.modifiers.caps_lock = (state.kbd_bytes[0x14] & 0x01) != 0,
        0x90 => state.modifiers.num_lock = (state.kbd_bytes[0x90] & 0x01) != 0,
        _ => {}
    }
}

pub(super) fn sync_modifiers_to_state(state: &mut User32State, mods: ModifierFlags) {
    state.modifiers = mods;
    set_single_vk(state, 0x10, mods.shift);
    if !mods.shift {
        set_single_vk(state, 0xA0, false);
        set_single_vk(state, 0xA1, false);
    }
    set_single_vk(state, 0x11, mods.ctrl);
    if !mods.ctrl {
        set_single_vk(state, 0xA2, false);
        set_single_vk(state, 0xA3, false);
    }
    set_single_vk(state, 0x12, mods.alt);
    if !mods.alt {
        set_single_vk(state, 0xA4, false);
        set_single_vk(state, 0xA5, false);
    }
    if mods.caps_lock {
        state.kbd_bytes[0x14] |= 0x01;
    } else {
        state.kbd_bytes[0x14] &= !0x01;
    }
    if mods.num_lock {
        state.kbd_bytes[0x90] |= 0x01;
    } else {
        state.kbd_bytes[0x90] &= !0x01;
    }
}

/// copy_keyboard_state - Menyalin snapshot 256 byte `GetKeyboardState` dari `User32State`.
///
/// # Parameters
/// - `out_buf`: Buffer tujuan 256 byte.
pub(crate) fn copy_keyboard_state(out_buf: &mut [u8; 256]) {
    GLOBAL_KEY_BITMAP.copy_to_256(out_buf);
}

pub(super) fn sync_global_key_bitmap(state: &User32State) {
    for (idx, &byte) in state.kbd_bytes.iter().enumerate() {
        if let Ok(vk) = u8::try_from(idx) {
            GLOBAL_KEY_BITMAP.sync_byte(vk, byte);
        }
    }
}

/// apply_keyboard_state - Memperbarui status 256 tombol `SetKeyboardState` dan `KeyStateTable`.
///
/// # Parameters
/// - `in_buf`: Snapshot status tombol baru 256 byte.
pub(crate) fn apply_keyboard_state(in_buf: &[u8; 256]) {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.kbd_bytes.copy_from_slice(in_buf);
    for (idx, &byte) in in_buf.iter().enumerate() {
        if let Ok(vk) = u8::try_from(idx) {
            guard.key_state.set_key(vk, (byte & 0x80) != 0);
        }
    }
    guard.modifiers = ModifierFlags {
        shift: (in_buf[0x10] & 0x80) != 0
            || (in_buf[0xA0] & 0x80) != 0
            || (in_buf[0xA1] & 0x80) != 0,
        ctrl: (in_buf[0x11] & 0x80) != 0
            || (in_buf[0xA2] & 0x80) != 0
            || (in_buf[0xA3] & 0x80) != 0,
        alt: (in_buf[0x12] & 0x80) != 0
            || (in_buf[0xA4] & 0x80) != 0
            || (in_buf[0xA5] & 0x80) != 0,
        caps_lock: (in_buf[0x14] & 0x01) != 0,
        num_lock: (in_buf[0x90] & 0x01) != 0,
    };
    sync_global_key_bitmap(&guard);
}

/// map_virtual_key - Implementasi bersama `MapVirtualKeyA/W/ExW` untuk tipe `MAPVK_*` 0..=3.
///
/// # Parameters
/// - `code`: Kode sumber (VK atau scan code).
/// - `map_type`: `0 = VK_TO_VSC`, `1 = VSC_TO_VK`, `2 = VK_TO_CHAR`, `3 = VSC_TO_VK_EX`.
///
/// # Returns
/// Hasil pemetaan, atau `0` bila tidak ditemukan.
pub(crate) fn map_virtual_key(code: u32, map_type: u32) -> u32 {
    let Ok(code_u8) = u8::try_from(code) else {
        return 0;
    };
    let normalize_generic = |vk: u8| -> u8 {
        match vk {
            0xA0 | 0xA1 => 0x10,
            0xA2 | 0xA3 => 0x11,
            0xA4 | 0xA5 => 0x12,
            other => other,
        }
    };
    match map_type {
        // MAPVK_VK_TO_VSC
        0 => KEY_MAPPINGS
            .iter()
            .find(|e| e.vk == code_u8)
            .or_else(|| {
                let target = match code_u8 {
                    0x10 => 0xA0,
                    0x11 => 0xA2,
                    0x12 => 0xA4,
                    _ => return None,
                };
                KEY_MAPPINGS.iter().find(|e| e.vk == target)
            })
            .map_or(0, |e| u32::from(e.scan_code)),
        // MAPVK_VSC_TO_VK
        1 => KEY_MAPPINGS
            .iter()
            .find(|e| e.scan_code == code_u8 && !e.extended)
            .map_or(0, |e| u32::from(normalize_generic(e.vk))),
        // MAPVK_VK_TO_CHAR
        2 => {
            if code_u8.is_ascii_uppercase() || code_u8.is_ascii_digit() {
                return u32::from(code_u8);
            }
            KEY_MAPPINGS
                .iter()
                .find(|e| e.vk == code_u8)
                .and_then(|e| e.unshifted)
                .map_or(0, u32::from)
        }
        // MAPVK_VSC_TO_VK_EX
        3 => KEY_MAPPINGS
            .iter()
            .find(|e| e.scan_code == code_u8 && !e.extended)
            .map_or(0, |e| u32::from(e.vk)),
        _ => 0,
    }
}

/// translate_vk_to_unicode - Implementasi `ToUnicodeEx` berbasis tabel US QWERTY + modifier aktif.
///
/// # Parameters
/// - `vk`: Kode virtual-key Win32.
/// - `key_state_ptr`: Pointer opsional array 256 byte `GetKeyboardState`.
/// - `out_buf`: Buffer keluaran UTF-16.
/// - `out_cap`: Kapasitas buffer keluaran dalam unit `u16`.
///
/// # Returns
/// Jumlah unit UTF-16 yang ditulis (`0` bila tidak ada karakter atau argumen tidak valid).
pub(crate) fn translate_vk_to_unicode(
    vk: u32,
    key_state_ptr: *const u8,
    out_buf: *mut u16,
    out_cap: i32,
) -> i32 {
    if out_buf.is_null() || out_cap <= 0 {
        return 0;
    }
    let Ok(vk_u8) = u8::try_from(vk) else {
        return 0;
    };
    let mut ks = [0u8; 256];
    if !key_state_ptr.is_null() {
        // SAFETY: Kontrak `ToUnicodeEx` menjamin `key_state_ptr` readable 256 byte.
        unsafe { core::ptr::copy_nonoverlapping(key_state_ptr, ks.as_mut_ptr(), 256) };
    } else {
        copy_keyboard_state(&mut ks);
    }
    let mods = ModifierFlags {
        shift: (ks[0x10] & 0x80) != 0 || (ks[0xA0] & 0x80) != 0 || (ks[0xA1] & 0x80) != 0,
        ctrl: (ks[0x11] & 0x80) != 0 || (ks[0xA2] & 0x80) != 0 || (ks[0xA3] & 0x80) != 0,
        alt: (ks[0x12] & 0x80) != 0 || (ks[0xA4] & 0x80) != 0 || (ks[0xA5] & 0x80) != 0,
        caps_lock: (ks[0x14] & 0x01) != 0,
        num_lock: (ks[0x90] & 0x01) != 0,
    };
    let ch_opt = if mods.ctrl && !mods.alt {
        ctrl_control_char(vk_u8)
    } else if mods.alt && !mods.ctrl {
        None
    } else {
        KEY_MAPPINGS
            .iter()
            .find(|e| e.vk == vk_u8)
            .and_then(|e| us_qwerty_char_for_entry(e, mods.shift, mods.caps_lock, mods.num_lock))
    };
    let Some(cp) = ch_opt else {
        return 0;
    };
    let Some(ch) = char::from_u32(cp) else {
        return 0;
    };
    let mut encoded = [0u16; 2];
    let units = ch.encode_utf16(&mut encoded);
    let Ok(cap) = usize::try_from(out_cap) else {
        return 0;
    };
    if units.len() > cap {
        return 0;
    }
    // SAFETY: `out_buf` non-null dan writable minimal `out_cap >= units.len()` unit `u16`.
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), out_buf, units.len()) };
    i32::try_from(units.len()).unwrap_or(0)
}

pub(super) extern "win64" fn user32_map_virtual_key_a(code: u32, map_type: u32) -> u32 {
    map_virtual_key(code, map_type)
}

