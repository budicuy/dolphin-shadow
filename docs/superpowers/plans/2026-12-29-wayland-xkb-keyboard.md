# Wayland XKB Full Keyboard Input Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengaktifkan dukungan penuh seluruh tombol keyboard, tanda baca/simbol (`.`, `,`, `@`, dll.), modifier kiri/kanan (`CTRL`/`SHIFT`/`ALT`/`CapsLock`/`NumLock`), dan pintasan `CTRL + A..Z` lintas layout keyboard, hardware evdev, dan distro Linux ber-Wayland.

**Architecture:** Tambahkan modul tipis `xkb_keymap.rs` yang memuat `libxkbcommon.so.0` lewat `dlopen` untuk memproses `wl_keyboard.keymap` dan `wl_keyboard.modifiers`, alirkan `WaylandInputEvent::Modifiers` serta `text_utf32` melalui `wayland_client.rs`, lalu perluas pemetaan `evdev` ↔ `VK` ↔ AT Set 1 scan code, `l_param`, aturan `WM_CHAR` (`Ctrl+A..Z` & `AltGr`), fallback US QWERTY, `GetKeyboardState`/`SetKeyboardState`, `GetKeyboardLayout`, `MapVirtualKeyA/W/ExW`, dan `ToUnicodeEx` di `user32_api.rs` & `user32_wave5b.rs`.

**Tech Stack:** Rust (`crates/wayland-runner`), `libxkbcommon.so.0` (`dlopen`), `libwayland-client.so.0` (`wl_keyboard` v5).

**Spec:** `docs/superpowers/specs/2026-12-29-wayland-xkb-keyboard-design.md`

## Global Constraints

- Perubahan terisolasi penuh di `crates/wayland-runner` (4 crate inti `#![no_std]` tidak berubah, nol dependensi baru di `Cargo.toml`).
- Header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`; nol kata `dolphin`/`shadow` di luar header baris 1.
- Nol `#[allow(...)]`, nol `#![allow(...)]`, `dead_code = "deny"`, nol `.unwrap()`/`.expect()` di kode produksi maupun test (gunakan `match` / `let ... else { panic!(...) }`).
- Komentar Linux kernel-doc pada item publik/non-trivial dan `// SAFETY:` di atas setiap blok `unsafe`.
- Tidak boleh melakukan link keras terhadap `libxkbcommon.so.0`; wajib `dlopen` opsional dengan fallback statis US QWERTY.
- Setiap task mengikuti TDD ketat (RED → verify RED → GREEN → verify GREEN → commit) dan lulus `cargo test --workspace` serta `cargo clippy --workspace --all-targets -- -D warnings`.

## Review Focus

1. **Keymap `fd` invalid, `format != 1`, atau `size` sangat besar:** `load_keymap_from_fd` tidak boleh panik, wajib selalu menutup `fd >= 0`, dan menolak `size > 4 MiB` tanpa alokasi liar (diuji di Task 1).
2. **`libxkbcommon.so.0` / keymap belum tersedia (fallback US QWERTY):** Menekan `Shift+2` tetap menghasilkan `'@'`, `.` menghasilkan `'.'`, `,` menghasilkan `','`, dan `CapsLock` membalik huruf `a–z` (diuji di Task 3).
3. **`AltGr` (`Ctrl+Alt` bersama) vs `Ctrl+A`:** `Ctrl+A` (tanpa `Alt`) menghasilkan `WM_CHAR(0x01)` dan **tidak** mengirim `'a'`; kombinasi `Ctrl+Alt+2` (layout EU `AltGr`) tetap meneruskan `text_utf32 = Some('@')` dan tidak ditelan sebagai karakter kontrol (diuji di Task 3).
4. **Sinkronisasi modifier kiri/kanan + `GetKeyboardState()` + `u32_set_keyboard_state`:** Menekan `LCtrl` (evdev `29`) menyetel `VK_LCONTROL` (`0xA2`) **dan** `VK_CONTROL` (`0x11`) baik di `GetKeyState`/`GetAsyncKeyState` maupun `GetKeyboardState` (`0x80`); `u32_set_keyboard_state([0x80])` lalu `u32_get_keyboard_state` tetap mengembalikan tepat `0x80` (bukan `0x81`) sehingga test Wave 5B tetap lulus (diuji di Task 3).
5. **`ToUnicodeEx` dengan buffer null/pendek dan `VK` non-karakter:** Tidak boleh dereference null atau menulis melewati `cch_buff`; karakter `Ctrl+A` mengembalikan `1` dengan `0x0001` (diuji di Task 3).

---

### Task 1: Modul `xkb_keymap.rs` (`dlopen("libxkbcommon.so.0")`)

**Files:**
- Create: `crates/wayland-runner/src/xkb_keymap.rs`
- Modify: `crates/wayland-runner/src/main.rs` (tambahkan `mod xkb_keymap;`)

**Interfaces:**
- Consumes: `crate::ffi::DynamicLibrary`, `core::ffi::c_int`.
- Produces:
  - `#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ModifierFlags { pub shift: bool, pub ctrl: bool, pub alt: bool, pub caps_lock: bool, pub num_lock: bool }`
  - `pub struct XkbKeymapState` dengan method:
    - `pub fn new() -> Self`
    - `pub fn load_keymap_from_fd(&mut self, format: u32, fd: c_int, size: u32) -> bool` (selalu menutup `fd >= 0`, batas `MAX_KEYMAP_BYTES = 4 * 1024 * 1024`, menerima hanya `format == 1`)
    - `pub fn update_modifiers(&mut self, depressed: u32, latched: u32, locked: u32, group: u32) -> ModifierFlags`
    - `pub fn translate_key_utf32(&self, evdev_key: u32) -> Option<u32>` (meneruskan `evdev_key.checked_add(8)?` ke `xkb_state_key_get_utf32`, mengembalikan `None` bila `0`)

- [ ] **Step 1: Write the failing tests**

Buat `crates/wayland-runner/src/xkb_keymap.rs` hanya dengan kerangka stub minimal agar belum lulus, lalu tulis unit test:
- `xkb_keymap_loads_us_layout_and_translates_shift_symbols`:
  - Ambil keymap US via `xkb_keymap_new_from_names`? (Tidak perlu simbol tambahan — gunakan string keymap XKB teks US minimal valid atau baca `xkbcli`? Lebih deterministik & mandiri: jika `libxkbcommon.so.0` tersedia, pakai `pipe` + tulis keymap teks US valid singkat — atau gunakan file `/usr/share/X11/xkb` / `xkb_keymap_new_from_string` dengan definisi `xkb_keymap` 35-baris minimal yang memetakan `KEY_A` (`<AC01>` = 38), `KEY_2` (`<AE02>` = 11), `KEY_DOT` (`<AB09>` = 60), `KEY_COMMA` (`<AB08>` = 59), `KEY_LEFTSHIFT` (`<LFSH>` = 50), `KEY_LEFTCTRL` (`<LCTL>` = 37), dan `Shift` modifier!).
  - Verifikasi `state.load_keymap_from_fd(1, read_fd, len)` == `true`.
  - Verifikasi `translate_key_utf32(30)` == `Some(u32::from(b'a'))`, `translate_key_utf32(52)` == `Some(u32::from(b'.'))`, `translate_key_utf32(51)` == `Some(u32::from(b','))`.
  - Panggil `update_modifiers(1, 0, 0, 0)` (bit `Shift`) → verifikasi `mods.shift == true`, `translate_key_utf32(30)` == `Some(u32::from(b'A'))`, `translate_key_utf32(3)` == `Some(u32::from(b'@'))`.
  - Panggil `update_modifiers(0, 0, 0, 0)` → verifikasi `mods.shift == false`, `translate_key_utf32(3)` == `Some(u32::from(b'2'))`.
- `xkb_keymap_rejects_invalid_format_fd_and_oversize`:
  - `load_keymap_from_fd(0, -1, 10)` == `false`.
  - `load_keymap_from_fd(1, -1, 0)` == `false`.
  - `load_keymap_from_fd(1, valid_pipe_fd, 5 * 1024 * 1024)` == `false` (dan memverifikasi `valid_pipe_fd` sudah ditutup).
  - `translate_key_utf32(u32::MAX)` == `None`.

Tambahkan `mod xkb_keymap;` di `crates/wayland-runner/src/main.rs`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p wayland-runner xkb_keymap`
Expected: FAIL (belum terimplementasi).

- [ ] **Step 3: Implement `XkbKeymapState` in `crates/wayland-runner/src/xkb_keymap.rs`**

Muat simbol `libxkbcommon.so.0` lewat `DynamicLibrary::open("libxkbcommon.so.0")` sekali dengan `OnceLock<Option<&'static XkbLibrary>>`:
- `xkb_context_new(0)`
- `xkb_context_unref`
- `xkb_keymap_new_from_string(ctx, ptr, 1 /* XKB_KEYMAP_FORMAT_TEXT_V1 */, 0)`
- `xkb_keymap_unref`
- `xkb_state_new`
- `xkb_state_unref`
- `xkb_state_update_mask(state, depressed, latched, locked, 0, 0, group)`
- `xkb_state_key_get_utf32(state, keycode)`
- `xkb_state_mod_name_is_active(state, name, 8 /* XKB_STATE_MODS_EFFECTIVE */)` untuk nama `"Shift"`, `"Control"`, `"Mod1"`, `"Lock"`, `"Mod2"`.

Baca `fd` via `extern "C" fn read(...)` ke `Vec<u8>` (maks `MAX_KEYMAP_BYTES`), tambahkan `\0`, selalu `close(fd)` lewat guard/sebelum return, dan bebaskan `xkb_state` → `xkb_keymap` → `xkb_context` pada `Drop`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p wayland-runner xkb_keymap`
Expected: PASS (2/2 test `xkb_keymap`).

- [ ] **Step 5: Commit**

*(Catatan: karena `dead_code = "deny"`, bila `wayland_client.rs` belum memanggil method `XkbKeymapState` pada commit terpisah, simpan perubahan Task 1 bersama Task 2 dalam satu commit agar setiap commit selalu hijau dengan nol `#[allow(dead_code)]`.)*

---

### Task 2: Integrasi `XkbKeymapState` di `wayland_client.rs`

**Files:**
- Modify: `crates/wayland-runner/src/wayland_client.rs`
- Modify: `crates/wayland-runner/src/user32_api.rs` (hanya sesuaikan pattern match `WaylandInputEvent::Key` & `Modifiers` agar tetap kompilasi sementara sampai Task 3 selesai)

**Interfaces:**
- Consumes: `ModifierFlags`, `XkbKeymapState` dari Task 1.
- Produces:
  - Varian baru `WaylandInputEvent`:
    - `Key { key: u32, pressed: bool, time_ms: u32, text_utf32: Option<u32> }`
    - `Modifiers { mods: ModifierFlags }`
  - `RegistryGlobals.xkb: XkbKeymapState` terhubung ke `on_kbd_keymap`, `on_kbd_modifiers`, dan `on_kbd_key`.

- [ ] **Step 1: Write the failing test**

Tambahkan unit test `wayland_client_keyboard_event_carries_xkb_utf32_and_modifiers` di `crates/wayland-runner/src/wayland_client.rs`:
- Buat `RegistryGlobals` uji (memakai `WaylandLibrary::get()` dan `XkbKeymapState::new()`), panggil `on_kbd_keymap` dengan keymap teks US valid via `pipe`, lalu panggil `on_kbd_modifiers` (`depressed = 1`), lalu `on_kbd_key` untuk evdev `3` (`KEY_2`, `state = 1`).
- Verifikasi antrean `globals.input_events` berisi:
  1. `WaylandInputEvent::Modifiers { mods }` dengan `mods.shift == true`.
  2. `WaylandInputEvent::Key { key: 3, pressed: true, text_utf32: Some(u32::from(b'@')), .. }`.
- Panggil `on_kbd_key` dengan `state = 0` → verifikasi `text_utf32 == None`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p wayland-runner wayland_client_keyboard_event_carries_xkb_utf32_and_modifiers`
Expected: FAIL (compile error karena `WaylandInputEvent::Modifiers` dan `text_utf32` belum ada).

- [ ] **Step 3: Wire `XkbKeymapState` into `RegistryGlobals` and keyboard callbacks in `crates/wayland-runner/src/wayland_client.rs`**

- Tambahkan `text_utf32: Option<u32>` ke `WaylandInputEvent::Key` dan varian `WaylandInputEvent::Modifiers { mods: ModifierFlags }`.
- Tambahkan `xkb: XkbKeymapState` ke `RegistryGlobals` (inisialisasi `XkbKeymapState::new()` di `connect_to`).
- `on_kbd_keymap`: panggil `globals.xkb.load_keymap_from_fd(format, fd, size)` (bila `data` null tapi `fd >= 0`, tetap `close(fd)`).
- `on_kbd_modifiers`: panggil `let mods = globals.xkb.update_modifiers(depressed, latched, locked, group);` lalu `globals.input_events.push(WaylandInputEvent::Modifiers { mods });`.
- `on_kbd_key`: isi `text_utf32: if state != 0 { globals.xkb.translate_key_utf32(key) } else { None }`.
- Sesuaikan match di `user32_api.rs` sementara (ignore field baru sampai Task 3).

- [ ] **Step 4: Run tests to verify Task 1 & 2 pass**

Run: `cargo test -p wayland-runner`
Expected: PASS (seluruh test `wayland-runner`, termasuk `xkb_keymap` dan `wayland_client_keyboard_event_carries_xkb_utf32_and_modifiers`).

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/main.rs crates/wayland-runner/src/xkb_keymap.rs crates/wayland-runner/src/wayland_client.rs crates/wayland-runner/src/user32_api.rs
git commit -m "feat(wayland-runner): decode Wayland wl_keyboard keymap and modifiers via libxkbcommon"
```

---

### Task 3: Pemetaan `evdev` Lengkap, `l_param`, `Ctrl+A..Z`/`AltGr`, & Sinkronisasi Win32

**Files:**
- Modify: `crates/wayland-runner/src/user32_api.rs`
- Modify: `crates/wayland-runner/src/user32_wave5b.rs`

**Interfaces:**
- Consumes: `WaylandInputEvent::Key { key, pressed, time_ms, text_utf32 }`, `WaylandInputEvent::Modifiers { mods }`, `ModifierFlags` dari Task 2.
- Produces:
  - `pub(crate) fn copy_keyboard_state(out_buf: &mut [u8; 256])` dan `pub(crate) fn apply_keyboard_state(in_buf: &[u8; 256])` di `user32_api.rs` (dipakai oleh `u32_get_keyboard_state`/`u32_set_keyboard_state` di `user32_wave5b.rs`).
  - `pub(crate) fn map_virtual_key(code: u32, map_type: u32) -> u32` di `user32_api.rs` (dipakai oleh `MapVirtualKeyA`, `MapVirtualKeyW`, `MapVirtualKeyExW`).
  - `pub(crate) fn translate_vk_to_unicode(vk: u32, key_state_ptr: *const u8, out_buf: *mut u16, out_cap: i32) -> i32` di `user32_api.rs` (dipakai oleh `ToUnicodeEx`).
  - `GetKeyboardLayout` mengembalikan `0x0409_0409` di `user32_wave5b.rs`.
  - `User32State.kbd_bytes: [u8; 256]` + `User32State.modifiers: ModifierFlags` tersinkron penuh dengan `KeyStateTable`.

- [ ] **Step 1: Write the failing tests**

Tambahkan 3 unit test di `crates/wayland-runner/src/user32_api.rs`:
1. `user32_evdev_table_maps_all_oem_navigation_modifiers_and_numpad`:
   - Uji seluruh tanda baca OEM (`.`, `,`, `-`, `=`, `[`, `]`, `;`, `'`, `` ` ``, `\`, `/`, ISO `86` → `0xE2`), navigasi (`Delete`/`Home`/`End`/`PageUp`/`PageDown`/`Insert`), modifier sisi kiri/kanan (`29`→`0xA2`, `97`→`0xA3`, `42`→`0xA0`, `54`→`0xA1`, `56`→`0xA4`, `100`→`0xA5`), `CapsLock` (`58`→`0x14`), `NumLock` (`69`→`0x90`), numpad (`71..=83`, `55`, `74`, `78`, `96`, `98`), dan pastikan setiap entri punya `scan_code != 0`.
2. `user32_keyboard_handles_shift_symbols_ctrl_a_altgr_and_lparam`:
   - Fallback US QWERTY (saat `text_utf32: None`): `Shift+2` → `WM_CHAR('@')`, `Shift+a` → `WM_CHAR('A')`, `CapsLock` + `a` → `WM_CHAR('A')`, `.` → `WM_CHAR('.')`, `,` → `WM_CHAR(',')`.
   - `Ctrl+A`: tekan `evdev 29` (`LCtrl`) → verifikasi `kbd_bytes[0xA2] == 0x80`, `kbd_bytes[0x11] == 0x80`, `key_state.key_state(0x11) < 0`, `key_state.key_state(0xA2) < 0`; lalu tekan `evdev 30` (`A`) → verifikasi `WM_KEYDOWN('A')` memiliki `l_param` dengan scan code `0x1E << 16` & bit repeat `1`, serta `WM_CHAR` bernilai `0x01` (bukan `'a'`). Lepas `A` → verifikasi `WM_KEYUP` menyetel bit `30` dan `31` (`0xC000_0000`).
   - `AltGr` (`Ctrl+Alt` bersama) + `evdev 3` (`text_utf32: Some(b'@' as u32)`): verifikasi `WM_CHAR` tetap mengirim `'@'`, tidak ditelan sebagai kontrol.
   - `Alt` saja (tanpa `Ctrl`) + `evdev 30` → tidak mengirim `WM_CHAR('a')`.
3. `user32_map_virtual_key_to_unicode_and_keyboard_layout_work`:
   - `map_virtual_key(0x41, 0)` == `0x1E` (`MAPVK_VK_TO_VSC`).
   - `map_virtual_key(0x1E, 1)` == `0x41` (`MAPVK_VSC_TO_VK`).
   - `map_virtual_key(0xBE, 2)` == `u32::from(b'.')` (`MAPVK_VK_TO_CHAR`).
   - `map_virtual_key(0xBC, 2)` == `u32::from(b',')`.
   - `translate_vk_to_unicode`: `VK_2` + `Shift` (`ks[0x10] = 0x80`) → `'@'`, `VK_A` + `Ctrl` → `0x0001`, buffer null atau `out_cap <= 0` → `0` tanpa panik.
   - `GetKeyboardLayout(0)` == `0x0409_0409`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p wayland-runner user32_evdev_table_maps_all_oem`
Expected: FAIL (compile error karena fungsi dan konstanta baru belum ada).

- [ ] **Step 3: Implement full key table, `l_param`, `Ctrl+A..Z`/`AltGr`, and Win32 sync in `user32_api.rs` and `user32_wave5b.rs`**

- Di `crates/wayland-runner/src/user32_api.rs`:
  - Ganti `evdev_to_vk` dengan `KeyMapping { vk: u8, scan_code: u8, extended: bool }` (`evdev_to_key_mapping(key: u32) -> Option<KeyMapping>`).
  - Tambahkan `build_key_lparam(scan_code: u8, extended: bool, pressed: bool, prev_down: bool) -> i64`.
  - Tambahkan `us_qwerty_char(evdev_key: u32, shift: bool, caps_lock: bool, num_lock: bool) -> Option<u32>`.
  - Tambahkan `resolve_wm_char(vk: u8, evdev_key: u32, text_utf32: Option<u32>, mods: ModifierFlags) -> Option<u32>` (menerapkan aturan `Ctrl+A..Z` / `0x1B..=0x1F` bila `ctrl && !alt`, suppress bila `alt && !ctrl`, selain itu `text_utf32.or_else(|| us_qwerty_char(...))`).
  - Di `User32State`: tambahkan `kbd_bytes: [u8; 256]` dan `modifiers: ModifierFlags`; buat helper `set_vk_pressed(state, vk, pressed)` yang memperbarui `kbd_bytes[vk]` (`0x80` saat tekan, toggle `0x01` hanya untuk `0x14`/`0x90`/`0x91`), `key_state.set_key(vk, pressed)`, dan sinkronisasi pasangan kiri/kanan ↔ generic (`0xA2`/`0xA3` ↔ `0x11`, `0xA0`/`0xA1` ↔ `0x10`, `0xA4`/`0xA5` ↔ `0x12`).
  - Pada `WaylandInputEvent::Modifiers { mods }`: perbarui `state.modifiers` dan sinkronkan bit modifier/toggle (`VK_SHIFT`, `VK_CONTROL`, `VK_MENU`, `VK_CAPITAL`, `VK_NUMLOCK`) ke `state.kbd_bytes` & `state.key_state`.
  - Pada `WaylandInputEvent::FocusLost`: reset `state.key_state`, `state.kbd_bytes` (pertahankan toggle `CapsLock`/`NumLock`), dan `state.modifiers` (`shift/ctrl/alt = false`).
  - Ekspor `copy_keyboard_state`, `apply_keyboard_state`, `map_virtual_key`, `translate_vk_to_unicode`, dan arahkan `"MapVirtualKeyA"` ke handler `user32_map_virtual_key_a`.
- Di `crates/wayland-runner/src/user32_wave5b.rs`:
  - Arahkan `u32_get_keyboard_state` / `u32_set_keyboard_state` ke `crate::user32_api::copy_keyboard_state` / `apply_keyboard_state` (hapus `kbd_state_buf()`).
  - Arahkan `u32_map_virtual_key_w` / `u32_map_virtual_key_ex_w` ke `crate::user32_api::map_virtual_key`.
  - Implementasikan `u32_get_keyboard_layout` → `0x0409_0409` dan `u32_to_unicode_ex` → `crate::user32_api::translate_vk_to_unicode` (hapus stub `u32_5b_stub_053` dan `u32_5b_stub_112` agar nol `dead_code`).

- [ ] **Step 4: Run full workspace tests, clippy, and release build**

Run:
```bash
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo build --release --workspace
```
Expected: seluruh test PASS, 0 clippy warnings, build release sukses.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/user32_api.rs crates/wayland-runner/src/user32_wave5b.rs
git commit -m "feat(wayland-runner): add full evdev/Win32 keyboard mapping, Ctrl+A/AltGr, and keyboard state sync"
```
