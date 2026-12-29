# Desain Perbaikan Input Keyboard Wayland (XKB Penuh, Modifier, & Simbol)

**Tanggal:** 2026-12-29  
**Cakupan:** Perubahan kecil terisolasi di crate `crates/wayland-runner` (4 crate inti `#![no_std]` tidak berubah, nol dependensi baru di `Cargo.toml`).

---

## 1. Tujuan & Masalah

Saat pengujian interaktif `StarRail.exe`, input keyboard gagal pada:
- Tombol tanda baca/simbol (`.`, `,`, `-`, `=`, `[`, `]`, `;`, `'`, `` ` ``, `\`, `/`), navigasi teks (`Delete`, `Home`, `End`, `PageUp/Down`, `Insert`), `CapsLock`, dan numpad.
- Karakter bergeser (`Shift+2` → `@`, huruf besar `A–Z`, simbol `!#$%^&*()_+{}:|<>?~"`).
- Modifier `CTRL`/`SHIFT`/`ALT` dan pintasan `CTRL + A` (*select all* di kolom email/teks).

Akar masalah yang ditemukan:
1. `evdev_to_vk()` hanya memetakan alfanumerik, `F1–F12`, panah, dan beberapa tombol kontrol.
2. `on_kbd_keymap` langsung menutup fd keymap dan `on_kbd_modifiers` kosong.
3. Kode sisi kiri/kanan (`VK_LCONTROL`/`VK_RCONTROL`, `VK_LSHIFT`/`VK_RSHIFT`, `VK_LMENU`/`VK_RMENU`) tidak disinkronkan, dan `GetKeyboardState()` di `user32_wave5b.rs` membaca buffer terpisah yang selalu nol.
4. `Ctrl+A` mengirim `WM_CHAR('a')` (bukan `0x01`), dan `l_param` pada `WM_KEYDOWN`/`WM_KEYUP` selalu `0`.
5. `GetKeyboardLayout` terpanggil di `StarRail.exe` dan masih mengembalikan `0x0`; `MapVirtualKeyA` / `ToUnicodeEx` masih return `0`.

**Target:**
- Semua tombol keyboard standar, tanda baca/simbol, navigasi teks, numpad, `Shift`/`CapsLock`/`NumLock`/`AltGr`, dan `CTRL + A..Z` bekerja akurat di semua layout keyboard (US, UK, DE, FR, JP, Dvorak, dll.), semua hardware berbasis evdev, dan semua distro Linux ber-Wayland.
- **Non-Goal:** Clipboard Wayland (`Ctrl+C`/`Ctrl+V`/`Ctrl+X`) dan IME CJK/preedit tidak masuk cakupan perubahan ini (bisa ditambah sebagai perubahan terpisah berikutnya).
- **Anti-Goal:** Tidak menambah dependensi Rust eksternal, tidak menyentuh 4 crate inti `#![no_std]`, dan tidak melakukan link keras terhadap `libxkbcommon.so.0` (wajib `dlopen` + fallback statis).

---

## 2. Batasan (`AGENTS.md`)

- 4 crate inti `#![no_std]` tidak berubah; seluruh logika baru berada di `crates/wayland-runner`.
- Header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`, nol kata `dolphin`/`shadow` di luar baris 1.
- Nol `#[allow(...)]`, nol `#![allow(...)]`, `dead_code = "deny"`, aritmetika aman (`checked_*` / `TryFrom`), komentar kernel-doc + `// SAFETY:`, lulus `cargo test --workspace` dan `cargo clippy --workspace --all-targets -- -D warnings`.

---

## 3. Pendekatan yang Dipertimbangkan

1. **Pendekatan 1 (Dipilih): `dlopen("libxkbcommon.so.0")` + fallback tabel US QWERTY statis + sinkronisasi penuh Win32**
   - Membaca keymap asli compositor (`wl_keyboard.keymap`) dan modifier (`wl_keyboard.modifiers`) lewat `libxkbcommon.so.0` (sudah menjadi dependensi wajib semua compositor Wayland).
   - Fallback ke tabel statis US QWERTY bila `libxkbcommon.so.0` atau keymap belum tersedia/gagal dibaca.
   - *Alasan dipilih:* Kompatibel penuh lintas layout keyboard, hardware, dan distro Linux tanpa menambah dependensi link keras.
2. **Pendekatan 2 (Ditolak): Tabel statis US QWERTY murni tanpa `libxkbcommon.so.0`**
   - *Alasan ditolak:* Gagal di layout non-US (UK, QWERTZ, AZERTY, Dvorak, AltGr, dead keys).

---

## 4. Rancangan Teknis

### 4.1 Modul `crates/wayland-runner/src/xkb_keymap.rs` (Baru)
- Memuat simbol `libxkbcommon.so.0` via `DynamicLibrary::open` (sekali per proses, opsional/fallible):
  - `xkb_context_new`, `xkb_context_unref`
  - `xkb_keymap_new_from_string`, `xkb_keymap_unref`
  - `xkb_state_new`, `xkb_state_unref`, `xkb_state_update_mask`
  - `xkb_state_key_get_utf32`, `xkb_state_mod_name_is_active`
- `XkbKeymapState`:
  - `load_keymap_from_fd(format: u32, fd: c_int, size: u32)`: bila `format == 1` (`XKB_KEYMAP_FORMAT_TEXT_V1`), baca `size` byte dari `fd` (batas aman, tambah NUL terminator), kompilasi keymap + state baru, lalu selalu tutup `fd`.
  - `update_modifiers(depressed: u32, latched: u32, locked: u32, group: u32)`: perbarui `xkb_state_update_mask` dan simpan bit modifier aktif (`shift`, `ctrl`, `alt`, `caps_lock`, `num_lock`).
  - `translate_key_utf32(evdev_key: u32) -> Option<u32>`: panggil `xkb_state_key_get_utf32(evdev_key + 8)`; kembalikan `None` bila `0`.
  - `Drop`: lepas `xkb_state`, `xkb_keymap`, `xkb_context` secara berurutan.

### 4.2 Integrasi `crates/wayland-runner/src/wayland_client.rs`
- Tambahkan varian `WaylandInputEvent::Modifiers { shift: bool, ctrl: bool, alt: bool, caps_lock: bool, num_lock: bool }` dan field `text_utf32: Option<u32>` pada `WaylandInputEvent::Key`.
- Di `on_kbd_keymap`: serahkan `(format, fd, size)` ke `globals.xkb.load_keymap_from_fd(...)` (selalu menutup `fd`).
- Di `on_kbd_modifiers`: perbarui `globals.xkb.update_modifiers(...)` dan antrekan `WaylandInputEvent::Modifiers` agar `KeyStateTable` ikut sinkron (termasuk `CapsLock`/`NumLock` awal).
- Di `on_kbd_key`: isi `text_utf32` dari `globals.xkb.translate_key_utf32(key)` (hanya saat `state != 0`).

### 4.3 Modul Tabel Keyboard & Sinkronisasi Win32 (`user32_api.rs`, `user32_wave5b.rs`)
- Perluas pemetaan `evdev` ↔ `VK` ↔ hardware scan code AT Set 1 (`extended: bool`) untuk:
  - Semua huruf `A–Z`, angka `0–9`, `F1–F12`.
  - Semua tanda baca OEM US: `-` (`0xBD`), `=` (`0xBB`), `[` (`0xDB`), `]` (`0xDD`), `\` (`0xDC`), `;` (`0xBA`), `'` (`0xDE`), `` ` `` (`0xC0`), `,` (`0xBC`), `.` (`0xBE`), `/` (`0xBF`), plus tombol ISO 102nd (`86` → `0xE2`).
  - Navigasi & edit: `ESC`, `Backspace`, `Tab`, `Enter`, `Space`, `Insert`, `Delete`, `Home`, `End`, `PageUp`, `PageDown`, panah.
  - Modifier kiri/kanan: `LCtrl`/`RCtrl` (`0xA2`/`0xA3` + sync `0x11`), `LShift`/`RShift` (`0xA0`/`0xA1` + sync `0x10`), `LAlt`/`RAlt` (`0xA4`/`0xA5` + sync `0x12`), `LWin`/`RWin` (`0x5B`/`0x5C`), `CapsLock` (`0x14`), `NumLock` (`0x90`), `ScrollLock` (`0x91`).
  - Numpad (`0–9`, `.`, `+`, `-`, `*`, `/`, `Enter`).
- Fallback karakter US QWERTY (`us_qwerty_char(evdev_key, shift, caps_lock, num_lock)`) dipakai bila `text_utf32` dari XKB bernilai `None` dan XKB belum termuat.
- Hitung `l_param` `WM_KEYDOWN`/`WM_KEYUP` akurat: `repeat_count (1) | (scan_code << 16) | (extended << 24) | (prev_down << 30) | (transition_up << 31)`.
- Aturan `WM_CHAR`:
  - Bila `Ctrl` aktif tanpa `Alt` (agar `AltGr` = `Ctrl+Alt` tidak tertelan): untuk `VK` `0x41..=0x5A` kirim `vk - 0x40` (`0x01..=0x1A`, mis. `Ctrl+A` → `0x01`); untuk `0xDB`/`0xDC`/`0xDD`/`0x36`/`0xBD` kirim `0x1B..=0x1F`.
  - Bila `Alt` aktif tanpa `Ctrl`: jangan kirim `WM_CHAR` teks biasa.
  - Selain itu: kirim `text_utf32` dari XKB (atau hasil fallback US QWERTY) bila valid.
- Sinkronisasi `GetKeyboardState` / `SetKeyboardState`: arahkan `u32_get_keyboard_state` dan `u32_set_keyboard_state` di `user32_wave5b.rs` langsung ke `User32State::key_state` (dengan mempertahankan semantik bit `0x80` untuk ditekan dan `0x01` untuk toggle agar test Wave 5B tetap lulus).
- Implementasikan `GetKeyboardLayout` → `0x0409_0409`, `MapVirtualKeyA/W/ExW` (`MAPVK_VK_TO_VSC=0`, `MAPVK_VSC_TO_VK=1`, `MAPVK_VK_TO_CHAR=2`, `MAPVK_VSC_TO_VK_EX=3`), dan `ToUnicodeEx` (memakai state `Shift`/`CapsLock`/`Ctrl` + fallback US QWERTY).

---

## 5. Rencana Verifikasi

1. **Unit Test TDD (RED → GREEN):**
   - `xkb_keymap`: memuat keymap teks US valid via `pipe`/`memfd` dan memverifikasi `a` → `'a'`, `Shift+a` → `'A'`, `Shift+2` → `'@'`, `.` → `'.'`, `,` → `','`, serta aman bila `fd` invalid atau `format != 1`.
   - `user32_api`: memverifikasi seluruh simbol OEM (`.`, `,`, `-`, `=`, `[`, `]`, `;`, `'`, `` ` ``, `\`, `/`, ISO `<`), `Shift+2` → `WM_CHAR('@')`, `Ctrl+A` → `WM_KEYDOWN(VK_CONTROL)` (`VK_LCONTROL`/`VK_CONTROL` aktif di state) + `WM_KEYDOWN('A')` + `WM_CHAR(0x01)` (bukan `'a'`), `AltGr` (`Ctrl+Alt`) tidak menelan `@`, `l_param` scan code + bit extended/transition, sinkronisasi `VK_LCONTROL`/`VK_CONTROL` dan `GetKeyboardState`, `GetKeyboardLayout` == `0x0409_0409`, `MapVirtualKeyA/W/ExW`, dan `ToUnicodeEx`.
2. **Gerbang Kualitas:** `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release --workspace`.
3. **Verifikasi Interaktif `StarRail.exe`:** jalankan ulang tanpa timeout agar pengguna dapat langsung menguji ketik email (`@`, `.`, `,`, simbol), `CTRL + A`, dan login.
