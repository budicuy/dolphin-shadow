// Copyright (c) budicuy by dolphin developer 2026
//! Pembungkus tipis `libxkbcommon.so.0` lewat `dlopen` untuk mendekode `wl_keyboard.keymap`.

use core::ffi::{c_char, c_int, c_void};
use std::ffi::CString;
use std::sync::OnceLock;

use crate::backend::process::ffi::DynamicLibrary;

unsafe extern "C" {
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn pread(fd: c_int, buf: *mut c_void, count: usize, offset: i64) -> isize;
    fn __errno_location() -> *mut c_int;
}

/// Konstanta `errno` Linux untuk retry sinyal dan deteksi pipe.
const EINTR: c_int = 4;
const ESPIPE: c_int = 29;

/// Format keymap XKB teks v1 (`WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1` / `XKB_KEYMAP_FORMAT_TEXT_V1`).
const XKB_KEYMAP_FORMAT_TEXT_V1: u32 = 1;
/// Batas atas ukuran keymap dari compositor (4 MiB) untuk mencegah alokasi liar.
const MAX_KEYMAP_BYTES: usize = 4 * 1024 * 1024;
/// Mask `XKB_STATE_MODS_EFFECTIVE = (1 << 3)` dari `xkbcommon.h`.
const XKB_STATE_MODS_EFFECTIVE: u32 = 8;
/// Offset standar Linux evdev ke keycode XKB (`evdev + 8`).
const EVDEV_TO_XKB_OFFSET: u32 = 8;

type XkbContextNewFn = unsafe extern "C" fn(u32) -> *mut c_void;
type XkbContextUnrefFn = unsafe extern "C" fn(*mut c_void);
type XkbKeymapNewFromStringFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, u32, u32) -> *mut c_void;
type XkbKeymapUnrefFn = unsafe extern "C" fn(*mut c_void);
type XkbStateNewFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type XkbStateUnrefFn = unsafe extern "C" fn(*mut c_void);
type XkbStateUpdateMaskFn =
    unsafe extern "C" fn(*mut c_void, u32, u32, u32, u32, u32, u32) -> u32;
type XkbStateKeyGetUtf32Fn = unsafe extern "C" fn(*mut c_void, u32) -> u32;
type XkbStateModNameIsActiveFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, u32) -> c_int;

struct XkbLibrary {
    _lib: DynamicLibrary,
    context_new: XkbContextNewFn,
    context_unref: XkbContextUnrefFn,
    keymap_new_from_string: XkbKeymapNewFromStringFn,
    keymap_unref: XkbKeymapUnrefFn,
    state_new: XkbStateNewFn,
    state_unref: XkbStateUnrefFn,
    state_update_mask: XkbStateUpdateMaskFn,
    state_key_get_utf32: XkbStateKeyGetUtf32Fn,
    state_mod_name_is_active: XkbStateModNameIsActiveFn,
}

// SAFETY: Pointer fungsi dari `libxkbcommon.so.0` hidup `'static` dan immutable setelah `dlopen`.
unsafe impl Send for XkbLibrary {}
// SAFETY: Pointer fungsi dari `libxkbcommon.so.0` hidup `'static` dan immutable setelah `dlopen`.
unsafe impl Sync for XkbLibrary {}

static XKB_LIB: OnceLock<Option<&'static XkbLibrary>> = OnceLock::new();

impl XkbLibrary {
    fn get() -> Option<&'static Self> {
        *XKB_LIB.get_or_init(|| Self::load().map(|lib| -> &'static Self { Box::leak(Box::new(lib)) }))
    }

    fn load() -> Option<Self> {
        let lib = DynamicLibrary::open("libxkbcommon.so.0").ok()?;
        // SAFETY: Setiap simbol dicocokkan langsung dengan ABI `/usr/include/xkbcommon/xkbcommon.h`.
        unsafe {
            let context_new: XkbContextNewFn =
                core::mem::transmute(lib.symbol("xkb_context_new").ok()?.as_ptr());
            let context_unref: XkbContextUnrefFn =
                core::mem::transmute(lib.symbol("xkb_context_unref").ok()?.as_ptr());
            let keymap_new_from_string: XkbKeymapNewFromStringFn =
                core::mem::transmute(lib.symbol("xkb_keymap_new_from_string").ok()?.as_ptr());
            let keymap_unref: XkbKeymapUnrefFn =
                core::mem::transmute(lib.symbol("xkb_keymap_unref").ok()?.as_ptr());
            let state_new: XkbStateNewFn =
                core::mem::transmute(lib.symbol("xkb_state_new").ok()?.as_ptr());
            let state_unref: XkbStateUnrefFn =
                core::mem::transmute(lib.symbol("xkb_state_unref").ok()?.as_ptr());
            let state_update_mask: XkbStateUpdateMaskFn =
                core::mem::transmute(lib.symbol("xkb_state_update_mask").ok()?.as_ptr());
            let state_key_get_utf32: XkbStateKeyGetUtf32Fn =
                core::mem::transmute(lib.symbol("xkb_state_key_get_utf32").ok()?.as_ptr());
            let state_mod_name_is_active: XkbStateModNameIsActiveFn =
                core::mem::transmute(lib.symbol("xkb_state_mod_name_is_active").ok()?.as_ptr());

            Some(Self {
                _lib: lib,
                context_new,
                context_unref,
                keymap_new_from_string,
                keymap_unref,
                state_new,
                state_unref,
                state_update_mask,
                state_key_get_utf32,
                state_mod_name_is_active,
            })
        }
    }
}

struct FdGuard(c_int);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: Compositor menyerahkan kepemilikan `fd` keymap ke klien untuk ditutup tepat sekali.
            unsafe {
                let _ = close(self.0);
            }
        }
    }
}

/// ModifierFlags - Status efektif modifier keyboard dari `xkb_state` atau fallback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModifierFlags {
    /// `Shift` efektif aktif.
    pub shift: bool,
    /// `Control` efektif aktif.
    pub ctrl: bool,
    /// `Alt` (`Mod1`) efektif aktif.
    pub alt: bool,
    /// `CapsLock` (`Lock`) terkunci aktif.
    pub caps_lock: bool,
    /// `NumLock` (`Mod2`) terkunci aktif.
    pub num_lock: bool,
}

/// XkbKeyText - Membedakan "keymap belum termuat" dari "XKB sengaja tidak menghasilkan karakter".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XkbKeyText {
    /// `libxkbcommon` atau keymap belum tersedia sehingga fallback US QWERTY boleh dipakai.
    NoKeymap,
    /// Keymap aktif, tetapi tombol ini (mis. dead key/Compose/navigasi) tidak menghasilkan karakter.
    NoChar,
    /// Code point UTF-32 hasil dekode XKB.
    Char(u32),
}

/// XkbKeymapState - Pemegang context/keymap/state `libxkbcommon` untuk satu koneksi Wayland.
pub struct XkbKeymapState {
    lib: Option<&'static XkbLibrary>,
    context: *mut c_void,
    keymap: *mut c_void,
    state: *mut c_void,
}

// SAFETY: `XkbKeymapState` diakses secara eksklusif di bawah `Mutex` koneksi Wayland.
unsafe impl Send for XkbKeymapState {}

impl Default for XkbKeymapState {
    fn default() -> Self {
        Self::new()
    }
}

impl XkbKeymapState {
    /// new - Membuat `XkbKeymapState` kosong sebelum event `wl_keyboard.keymap` pertama tiba.
    ///
    /// # Returns
    /// Instance siap pakai; bila `libxkbcommon.so.0` tidak tersedia, seluruh operasi menjadi no-op aman.
    pub fn new() -> Self {
        let lib = XkbLibrary::get();
        let context = match lib {
            // SAFETY: `xkb_context_new(0)` menerima flag default `XKB_CONTEXT_NO_FLAGS`.
            Some(xkb) => unsafe { (xkb.context_new)(0) },
            None => core::ptr::null_mut(),
        };
        Self {
            lib,
            context,
            keymap: core::ptr::null_mut(),
            state: core::ptr::null_mut(),
        }
    }

    /// load_keymap_from_fd - Memuat keymap teks XKB v1 dari `fd` compositor dan selalu menutup `fd`.
    ///
    /// # Parameters
    /// - `format`: Format keymap Wayland (hanya `1` = `XKB_KEYMAP_FORMAT_TEXT_V1` diterima).
    /// - `fd`: Descriptor file keymap milik klien (selalu ditutup sebelum fungsi kembali).
    /// - `size`: Ukuran keymap dalam byte (ditolak bila `0` atau `> 4 MiB`).
    ///
    /// # Returns
    /// `true` jika keymap berhasil dikompilasi dan `xkb_state` aktif.
    pub fn load_keymap_from_fd(&mut self, format: u32, fd: c_int, size: u32) -> bool {
        let _fd_guard = FdGuard(fd);
        if fd < 0 || format != XKB_KEYMAP_FORMAT_TEXT_V1 {
            return false;
        }
        let Ok(len) = usize::try_from(size) else {
            return false;
        };
        if len == 0 || len > MAX_KEYMAP_BYTES {
            return false;
        }
        let (Some(lib), false) = (self.lib, self.context.is_null()) else {
            return false;
        };

        let mut buf = vec![0u8; len];
        let mut total = 0usize;
        let mut use_read_fallback = false;
        while total < len {
            let rem = len.saturating_sub(total);
            let Ok(off) = i64::try_from(total) else {
                return false;
            };
            // SAFETY: `buf[total..]` writable sepanjang `rem` byte dan `fd` valid.
            // Utamakan `pread` dari offset 0 agar tidak menggeser offset file bersama `memfd`;
            // fallback ke `read` bila `fd` adalah pipe (`ESPIPE`).
            let n = unsafe {
                let dst = buf.as_mut_ptr().add(total).cast::<c_void>();
                if use_read_fallback {
                    read(fd, dst, rem)
                } else {
                    pread(fd, dst, rem, off)
                }
            };
            if n < 0 {
                // SAFETY: `__errno_location` mengembalikan pointer thread-local `errno` valid.
                let err = unsafe { *__errno_location() };
                if err == EINTR {
                    continue;
                }
                if !use_read_fallback && err == ESPIPE {
                    use_read_fallback = true;
                    continue;
                }
                return false;
            }
            if n == 0 {
                break;
            }
            let Ok(got) = usize::try_from(n) else {
                return false;
            };
            total = total.saturating_add(got);
        }
        if total == 0 {
            return false;
        }
        buf.truncate(total);
        // Compositor Wayland lazim menyertakan trailing '\0' di dalam `size`.
        while buf.last() == Some(&0) {
            buf.pop();
        }
        if buf.is_empty() {
            return false;
        }
        let Ok(c_keymap) = CString::new(buf) else {
            return false;
        };

        // SAFETY: `self.context` dan `c_keymap` valid null-terminated UTF-8/ASCII.
        let new_keymap = unsafe {
            (lib.keymap_new_from_string)(
                self.context,
                c_keymap.as_ptr(),
                XKB_KEYMAP_FORMAT_TEXT_V1,
                0,
            )
        };
        if new_keymap.is_null() {
            return false;
        }
        // SAFETY: `new_keymap` baru dibuat dan non-null.
        let new_state = unsafe { (lib.state_new)(new_keymap) };
        if new_state.is_null() {
            // SAFETY: Bersihkan keymap yang gagal membuat state.
            unsafe { (lib.keymap_unref)(new_keymap) };
            return false;
        }

        // SAFETY: Lepas state lama terlebih dahulu sebelum keymap lama.
        unsafe {
            if !self.state.is_null() {
                (lib.state_unref)(self.state);
            }
            if !self.keymap.is_null() {
                (lib.keymap_unref)(self.keymap);
            }
        }
        self.keymap = new_keymap;
        self.state = new_state;
        true
    }

    /// update_modifiers - Memperbarui mask modifier aktif `xkb_state` dan mengembalikan `ModifierFlags`.
    ///
    /// # Parameters
    /// - `depressed`, `latched`, `locked`, `group`: Parameter langsung dari `wl_keyboard.modifiers`.
    ///
    /// # Returns
    /// Snapshot `ModifierFlags` efektif setelah pembaruan state.
    pub fn update_modifiers(
        &mut self,
        depressed: u32,
        latched: u32,
        locked: u32,
        group: u32,
    ) -> ModifierFlags {
        let (Some(lib), false) = (self.lib, self.state.is_null()) else {
            return ModifierFlags::default();
        };
        // SAFETY: `self.state` non-null dan dibuat dari `self.keymap` aktif.
        unsafe {
            let _ = (lib.state_update_mask)(self.state, depressed, latched, locked, 0, 0, group);
            let is_active = |name: &core::ffi::CStr| -> bool {
                (lib.state_mod_name_is_active)(self.state, name.as_ptr(), XKB_STATE_MODS_EFFECTIVE)
                    > 0
            };
            ModifierFlags {
                shift: is_active(c"Shift"),
                ctrl: is_active(c"Control"),
                alt: is_active(c"Mod1"),
                caps_lock: is_active(c"Lock"),
                num_lock: is_active(c"Mod2"),
            }
        }
    }

    /// translate_key_text - Menerjemahkan kode `evdev` menjadi `XkbKeyText` lewat `xkb_state`.
    ///
    /// # Parameters
    /// - `evdev_key`: Kode tombol Linux evdev dari `wl_keyboard.key`.
    ///
    /// # Returns
    /// `XkbKeyText::NoKeymap` bila XKB/keymap belum aktif, `NoChar` bila tidak menghasilkan karakter,
    /// atau `Char(codepoint)` bila aktif dan valid.
    pub fn translate_key_text(&self, evdev_key: u32) -> XkbKeyText {
        let (Some(lib), false) = (self.lib, self.state.is_null()) else {
            return XkbKeyText::NoKeymap;
        };
        let Some(keycode) = evdev_key.checked_add(EVDEV_TO_XKB_OFFSET) else {
            return XkbKeyText::NoChar;
        };
        // SAFETY: `self.state` non-null dan valid.
        let ch = unsafe { (lib.state_key_get_utf32)(self.state, keycode) };
        if ch == 0 {
            XkbKeyText::NoChar
        } else {
            XkbKeyText::Char(ch)
        }
    }
}

impl Drop for XkbKeymapState {
    fn drop(&mut self) {
        let Some(lib) = self.lib else {
            return;
        };
        // SAFETY: Melepas objek berurutan dari anak ke induk (`state` -> `keymap` -> `context`).
        unsafe {
            if !self.state.is_null() {
                (lib.state_unref)(self.state);
            }
            if !self.keymap.is_null() {
                (lib.keymap_unref)(self.keymap);
            }
            if !self.context.is_null() {
                (lib.context_unref)(self.context);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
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
}
