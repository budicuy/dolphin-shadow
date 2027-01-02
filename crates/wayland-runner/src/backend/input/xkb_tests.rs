// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `xkb.rs`.

use super::*;

unsafe extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
}

const F_GETFD: c_int = 1;

/// Keymap XKB v1 minimal untuk unit test deterministik tanpa bergantung `/usr/share/X11/xkb`.
pub(crate) const MINIMAL_US_KEYMAP: &str = r#"
xkb_keymap {
    xkb_keycodes "test" {
        minimum = 8;
        maximum = 255;
        <AE02> = 11;
        <LCTL> = 37;
        <AC01> = 38;
        <LFSH> = 50;
        <AB08> = 59;
        <AB09> = 60;
        <LALT> = 64;
        <CAPS> = 66;
        <NMLK> = 77;
    };
    xkb_types "test" {
        type "ONE_LEVEL" { modifiers = none; };
        type "TWO_LEVEL" {
            modifiers = Shift;
            map[Shift] = Level2;
        };
        type "ALPHABETIC" {
            modifiers = Shift+Lock;
            map[Shift] = Level2;
            map[Lock] = Level2;
        };
    };
    xkb_compatibility "test" {
        interpret.useModMapMods = AnyLevel;
        interpret Shift_L { action = SetMods(modifiers=Shift); };
        interpret Control_L { action = SetMods(modifiers=Control); };
        interpret Alt_L { action = SetMods(modifiers=Mod1); };
        interpret Caps_Lock { action = LockMods(modifiers=Lock); };
        interpret Num_Lock { action = LockMods(modifiers=Mod2); };
    };
    xkb_symbols "test" {
        key <AE02> { [ 2, at ] };
        key <AC01> { [ a, A ] };
        key <AB08> { [ comma, less ] };
        key <AB09> { [ period, greater ] };
        key <LFSH> { [ Shift_L ] };
        key <LCTL> { [ Control_L ] };
        key <LALT> { [ Alt_L ] };
        key <CAPS> { [ Caps_Lock ] };
        key <NMLK> { [ Num_Lock ] };
        modifier_map Shift { <LFSH> };
        modifier_map Control { <LCTL> };
        modifier_map Mod1 { <LALT> };
        modifier_map Lock { <CAPS> };
        modifier_map Mod2 { <NMLK> };
    };
};
"#;

pub(crate) fn write_pipe_fd(bytes: &[u8]) -> c_int {
    let mut fds = [-1 as c_int; 2];
    // SAFETY: `fds` adalah array 2 `c_int` valid.
    assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `fds[1]` adalah ujung tulis pipe valid sepanjang `bytes.len()`.
    let written = unsafe { write(fds[1], bytes.as_ptr().cast::<c_void>(), bytes.len()) };
    // SAFETY: Menutup ujung tulis segera agar EOF terbaca bersih oleh loader.
    unsafe {
        let _ = close(fds[1]);
    }
    assert_eq!(usize::try_from(written).ok(), Some(bytes.len()));
    fds[0]
}

#[test]
fn xkb_keymap_loads_us_layout_and_translates_shift_symbols() {
    let mut state = XkbKeymapState::new();
    let bytes = MINIMAL_US_KEYMAP.as_bytes();
    let fd = write_pipe_fd(bytes);
    let len = u32::try_from(bytes.len()).unwrap_or(0);
    assert!(state.load_keymap_from_fd(1, fd, len));
    // `fd` wajib selalu ditutup setelah dimuat.
    // SAFETY: Memeriksa apakah `fd` sudah tertutup (`fcntl` mengembalikan `-1`).
    assert_eq!(unsafe { fcntl(fd, F_GETFD) }, -1);

    assert_eq!(state.translate_key_text(30), XkbKeyText::Char(u32::from(b'a')));
    assert_eq!(state.translate_key_text(3), XkbKeyText::Char(u32::from(b'2')));
    assert_eq!(state.translate_key_text(52), XkbKeyText::Char(u32::from(b'.')));
    assert_eq!(state.translate_key_text(51), XkbKeyText::Char(u32::from(b',')));

    // Shift aktif (bit 0 pada keymap XKB minimal).
    let mods = state.update_modifiers(1, 0, 0, 0);
    assert!(mods.shift);
    assert_eq!(state.translate_key_text(30), XkbKeyText::Char(u32::from(b'A')));
    assert_eq!(state.translate_key_text(3), XkbKeyText::Char(u32::from(b'@')));

    let cleared = state.update_modifiers(0, 0, 0, 0);
    assert!(!cleared.shift);
    assert_eq!(state.translate_key_text(3), XkbKeyText::Char(u32::from(b'2')));
}

#[test]
fn xkb_keymap_rejects_invalid_format_fd_and_oversize() {
    let mut state = XkbKeymapState::new();
    assert!(!state.load_keymap_from_fd(0, -1, 10));
    assert!(!state.load_keymap_from_fd(1, -1, 0));

    let fd = write_pipe_fd(b"dummy");
    assert!(!state.load_keymap_from_fd(1, fd, 5 * 1024 * 1024));
    // SAFETY: Memastikan `fd` tetap ditutup pada jalur penolakan oversize.
    assert_eq!(unsafe { fcntl(fd, F_GETFD) }, -1);
    assert_eq!(state.translate_key_text(u32::MAX), XkbKeyText::NoKeymap);
}
