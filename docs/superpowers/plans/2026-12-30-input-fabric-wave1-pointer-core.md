# Rencana Implementasi: Zero-IPC Unified Input Fabric — Wave 1 (Pointer Core, FSM Confined/Locked, Scroll v8, & Drag)

> **Untuk eksekutor agen:** WAJIB GUNAKAN SKILL: `superpowers:subagent-driven-development` (rekomendasi subagent) atau `superpowers:executing-plans` (eksekusi native) untuk menjalankan rencana ini task demi task. Setiap langkah memakai sintaks kotak centang (`- [ ]`) untuk pelacakan.

**Tujuan:** Membangun Wave 1 dari arsitektur **Zero-IPC Unified Input Fabric** 100% *clean-room*: `PointerModeMachine` (`Free`/`Confined`/`Locked`) dan `DualChannelCoalescer` murni `#![no_std]` terverifikasi Miri, protokol Wayland `wl_pointer` v8 (`wl_pointer.frame`, `axis_value120`, `confine_pointer`, `set_cursor_position_hint`), modul `input_hub.rs` terpisah dengan `AtomicKeyBitmap` bebas-lock + RawInput terdiskriminasi (`Mouse`/`Keyboard`/`HID`), serta verifikasi live tuntas untuk klik-tahan-drag, kamera 3D terkunci, dan scroll wheel di `StarRail.exe`. (Wave 2 — kursor `wl_shm` + GDI DIB, dan Wave 3 — `inotify`/`evdev` XInput + DirectInput 8 + HID/SetupAPI, masing-masing akan dibuatkan rencana terpisah setelah Wave 1 terverifikasi live.)

**Arsitektur:** Seluruh mesin state deterministik (`PointerModeMachine`, `RawInputRegFlags`, `FractionalAccumulator`, resolver scroll v8) berada di `crates/windows-runtime/src/input_fabric.rs` (`#![no_std]`) dan diverifikasi dengan Miri. Di `crates/wayland-runner`, `wayland_protocol.rs` dan `wayland_client.rs` ditingkatkan ke `wl_pointer` v8 transaksional dan constraint mutual-exclusion `confine_pointer`/`lock_pointer`, sedangkan modul baru `input_hub.rs` memegang state pointer/keyboard/raw-input dan memproyeksikannya ke `user32_api.rs` tanpa hop IPC tambahan serta pembacaan hot-path `AtomicU8[256]` bebas-lock.

**Tech Stack:** Rust 2024 (`#![no_std]` di `windows-runtime`, `std` + `dlopen` `libwayland-client.so.0` + `libxkbcommon.so.0` di `wayland-runner`), Miri (`cargo +nightly miri test`), `cargo clippy -- -D warnings`.

**Spesifikasi Acuan:** [docs/superpowers/specs/2026-12-30-universal-input-fabric-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-universal-input-fabric-design.md) (`b7e6557`)

## Batasan Global

- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) WAJIB tetap 100% `#![no_std]`, nol `std`, nol `libc`, nol dependency crate eksternal baru, nol `.unwrap()`/`.expect()`.
- Setiap file sumber Rust WAJIB diawali baris 1: `// Copyright (c) budicuy by dolphin developer 2026`, serta DILARANG memuat pengidentifikasi merek terlarang di luar baris 1 maupun referensi lapisan kompatibilitas eksternal di dokumentasi/komentar.
- Nol `#[allow(...)]` maupun `#![allow(...)]` di mana pun; `dead_code = "deny"`; wajib lulus `cargo clippy --workspace --all-targets -- -D warnings`.
- Seluruh struct ABI WAJIB `#[repr(C)]` fixed-width dengan `const _: () = assert!(core::mem::size_of::<...>() == ...)` (dan `offset_of!` bila relevan); setiap blok `unsafe` WAJIB memuat komentar `// SAFETY:`.
- Urutan lock ketat: `USER32_STATE` -> `GDI_BITMAP_TABLE` -> `EVDEV_HUB`, dan DILARANG menahan mutex apa pun saat memanggil `WndProc` guest atau syscall Wayland yang blocking.
- Nol hardcode nama game; dilarang menyentuh repo referensi eksternal maupun direktori instalasi game `/mnt/SSD_Data/GAME/HSR`; dilarang `git push` ke remote.

## Fokus Review (Mode Kegagalan yang Dikunci Uji)

1. **UI *software cursor* dengan `ClipCursor(&full_window_rect)` + `ShowCursor(FALSE)`:** Wajib tetap di mode `Confined` (tidak pernah dipromosikan paksa ke `Locked`) agar `wl_pointer.motion` tetap memperbarui `cursor_pos` dan drag tidak membeku -> dikunci di Task 1 (`input_fabric_confined_large_rect_stays_confined_even_when_cursor_hidden`).
2. **Drag pada mouse polling rate tinggi (8000Hz) melintasi transisi tombol:** Coalescing `WM_MOUSEMOVE` WAJIB hanya menggabungkan `WM_MOUSEMOVE` berurutan di ekor dengan `(hwnd, w_param)` identik dan DILARANG melewati batas `WM_LBUTTONDOWN`/`WM_LBUTTONUP` -> dikunci di Task 1 (`window_types_coalesce_mousemove_merges_same_wparam_only_and_respects_button_boundary`).
3. **Event transien `wl_pointer.leave` saat menyeret di tepi jendela:** DILARANG menghapus `capture_hwnd` maupun `clip_rect` (hanya `FocusLost` / `WindowDestroyed` yang boleh menghapusnya) -> dikunci di Task 1 & Task 4 (`user32_surface_leave_preserves_capture_and_clip_while_focus_lost_clears`).
4. **Transisi constraint `Confined <-> Locked` pada pasangan `(wl_surface, wl_pointer)` yang sama:** Wajib menghancurkan proxy constraint aktif sebelumnya (mengirim `zwp_locked_pointer_v1.set_cursor_position_hint` terlebih dahulu saat melepas `Locked`) SEBELUM membuat constraint baru -> dikunci di Task 2 (`wayland_client_constraint_transition_destroys_previous_before_creating_new`).
5. **`GetRawInputBuffer` berstride variabel yang mencampur `RIM_TYPEMOUSE` (48B) + `RIM_TYPEKEYBOARD` (40B) serta flag `RIDEV_NOLEGACY` / `RIDEV_REMOVE`:** Wajib menyelaraskan tiap entri pada batas 8 byte, mengembalikan jumlah struct, mengembalikan `ERROR_INSUFFICIENT_BUFFER (122)` saat buffer lebih kecil dari entri berikutnya, serta menekan pesan legacy `WM_*` saat `RIDEV_NOLEGACY` aktif -> dikunci di Task 3 (`input_hub_raw_input_buffer_variable_stride_and_ridev_flags`).

---

## Struktur File

- Buat: `crates/windows-runtime/src/input_fabric.rs` — Core `#![no_std]` terverifikasi Miri: `PointerModeMachine`, `PointerConstraintMode`, `PointerLockReason`, `RawInputRegFlags`, `FractionalAccumulator`, `ScrollAxisInput`, dan `resolve_scroll_delta_120`.
- Ubah: `crates/windows-runtime/src/window_types.rs` — Tambah `WM_MOUSEHWHEEL` (`0x020E`), `RIM_TYPEKEYBOARD` (`1`), `RIM_TYPEHID` (`2`), dan `MessageQueue::push_or_coalesce_mousemove`.
- Ubah: `crates/windows-runtime/src/lib.rs` — Ekspor `pub mod input_fabric;` beserta konstanta baru dari `window_types`.
- Ubah: `crates/wayland-runner/src/wayland_protocol.rs` — Naikkan `WL_SEAT_MAX_VERSION = 8`, perluas `WlPointerListener` menjadi 10 callback (`80 byte`, menambah `axis_value120`), tambah `ZWP_PTR_CONSTRAINTS_CONFINE_POINTER = 2`, `ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT = 1`, `ZWP_CONFINED_PTR_DESTROY = 0`, `ZWP_CONFINED_PTR_SET_REGION = 1`, `ZwpConfinedPointerListener` (`16 byte`), serta interface `confined_pointer` di `UnstablePointerInterfaces`.
- Ubah: `crates/wayland-runner/src/wayland_client.rs` — Tambah `PendingPointerFrame` (batching `wl_pointer.frame` dengan fallback langsung bila versi `< 5`), prioritas scroll `on_ptr_axis_value120`/`on_ptr_axis_discrete` (vertikal + horizontal), `apply_pointer_constraint` (`Free`/`Confined`/`Locked` mutual-exclusion + `set_cursor_position_hint`), serta pembersihan `confined_pointer` di `Drop`.
- Buat: `crates/wayland-runner/src/input_hub.rs` — Modul state input host terpisah: `AtomicKeyBitmap` (`[AtomicU8; 256]`) bebas-lock, pembungkus `PointerModeMachine`, `RawInputPacket` terdiskriminasi (`Mouse` 48B / `Keyboard` 40B / `Hid` 48B), store `HRAWINPUT` non-destruktif (2048 entri), antrean `GetRawInputBuffer` (512 entri), `RegisterRawInputDevices` (`RIDEV_NOLEGACY`/`RIDEV_REMOVE`/`RIDEV_INPUTSINK`), `GetRawInputDeviceList` / `GetRawInputDeviceInfoW` (`RIDI_DEVICENAME`/`RIDI_DEVICEINFO`/`RIDI_PREPARSEDDATA`), `GetClipCursor`, `DragDetect`, dan `SwapMouseButton`.
- Ubah: `crates/wayland-runner/src/user32_api.rs` & `crates/wayland-runner/src/main.rs` — Daftarkan `mod input_hub;`, delegasikan state & entrypoint Win32 mouse/keyboard/pointer/raw-input ke `input_hub`, tangani `WM_MOUSEMOVE` ter-coalesce + `WM_MOUSEHWHEEL`, serta jaga semantik `SurfaceLeave` vs `FocusLost`.

---

### Task 1: Core `#![no_std]` `PointerModeMachine`, Coalescing `MessageQueue`, & Resolver Scroll/Warp

**File:**
- Buat: `crates/windows-runtime/src/input_fabric.rs`
- Ubah: `crates/windows-runtime/src/window_types.rs`
- Ubah: `crates/windows-runtime/src/lib.rs`

**Antarmuka:**
- Mengonsumsi: `crate::window_types::{MsgLayout, PointLayout, RectLayout, WM_MOUSEMOVE}`
- Menghasilkan:
  - `windows_runtime::window_types::{WM_MOUSEHWHEEL, RIM_TYPEKEYBOARD, RIM_TYPEHID}`
  - `MessageQueue::push_or_coalesce_mousemove(&mut self, msg: MsgLayout)`
  - `windows_runtime::input_fabric::{PointerLockReason, PointerConstraintMode, PointerModeMachine, RawInputRegFlags, FractionalAccumulator, ScrollAxisInput, resolve_scroll_delta_120}`
  - `PointerModeMachine`: `new()`, `mode() -> PointerConstraintMode`, `active_clip_rect() -> Option<RectLayout>`, `should_hide_os_cursor() -> bool`, `cursor_display_count() -> i32`, `current_cursor() -> u64`, `set_clip_cursor(rect: Option<RectLayout>)`, `show_cursor(show: bool) -> i32`, `set_cursor(hcursor: u64) -> u64`, `set_directinput_exclusive(active: bool)`, `note_pointer_motion()`, `on_set_cursor_pos(x: i32, y: i32, now_ms: u32)`, `on_focus_lost()`, `on_window_destroyed()`
  - `RawInputRegFlags`: `RIDEV_REMOVE = 0x0000_0001`, `RIDEV_NOLEGACY = 0x0000_0030`, `RIDEV_INPUTSINK = 0x0000_0100`, serta `apply_flags`, `is_registered()`, `suppress_legacy()`, `wants_inputsink()`
  - `FractionalAccumulator::accumulate(&mut self, dx: f64, dy: f64) -> (i32, i32)` dan `reset(&mut self)`
  - `resolve_scroll_delta_120(input: ScrollAxisInput, invert_for_win32: bool) -> i16`

- [ ] **Langkah 1: Tulis unit test yang gagal (RED) di `window_types.rs` dan `input_fabric.rs`**

Di blok test `crates/windows-runtime/src/window_types.rs`, tambahkan:
```rust
#[test]
fn window_types_coalesce_mousemove_merges_same_wparam_only_and_respects_button_boundary() {
    let mut q = MessageQueue::new();
    let m1 = MsgLayout { hwnd: 1, message: WM_MOUSEMOVE, w_param: 1, l_param: 10, time: 1, pt: PointLayout { x: 10, y: 0 }, padding0: 0, padding1: 0 };
    let m2 = MsgLayout { hwnd: 1, message: WM_MOUSEMOVE, w_param: 1, l_param: 20, time: 2, pt: PointLayout { x: 20, y: 0 }, padding0: 0, padding1: 0 };
    q.push_or_coalesce_mousemove(m1);
    q.push_or_coalesce_mousemove(m2);
    assert_eq!(q.len(), 1);
    let btn_up = MsgLayout { hwnd: 1, message: WM_LBUTTONUP, w_param: 0, l_param: 20, time: 3, pt: PointLayout { x: 20, y: 0 }, padding0: 0, padding1: 0 };
    q.push(btn_up);
    let m3 = MsgLayout { hwnd: 1, message: WM_MOUSEMOVE, w_param: 0, l_param: 30, time: 4, pt: PointLayout { x: 30, y: 0 }, padding0: 0, padding1: 0 };
    q.push_or_coalesce_mousemove(m3);
    assert_eq!(q.len(), 3);
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(20));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.message), Some(WM_LBUTTONUP));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(30));
}
```
Di `crates/windows-runtime/src/input_fabric.rs`, tambahkan test yang memverifikasi:
1. `input_fabric_confined_large_rect_stays_confined_even_when_cursor_hidden`: `ClipCursor(Some(0,0,1920,1080))` -> `Confined`; `show_cursor(false)` (`count == -1`, `should_hide_os_cursor() == true`) TETAP menjaga `mode() == Confined` (melindungi UI *software cursor*); `ClipCursor(Some(960,540,960,540))` -> `Locked(ClipPoint)`; `ClipCursor(None)` -> `Free`.
2. `input_fabric_warp_detection_promotes_only_when_hidden_with_motion`: 3× `(note_pointer_motion() + on_set_cursor_pos(960, 540, t))` dalam 250 ms saat tersembunyi -> `Locked(CursorWarp)`; `show_cursor(true)` turun kembali ke `Confined(clip)` atau `Free`; pemanggilan tanpa gerak mouse atau berjarak > 250 ms TIDAK mempromosikan ke `Locked`.
3. `input_fabric_focus_lost_and_directinput_exclusive_and_scroll_priority`: `on_focus_lost()` mereset `Locked`/`Confined` ke `Free`; `set_directinput_exclusive(true)` mengunci dengan `DirectInputExclusive`; `resolve_scroll_delta_120` memprioritaskan `value120` (v8) -> `discrete * 120` (v5) -> `continuous * 8.0` (v1), menegasikan sumbu vertikal (`invert_for_win32 = true`) dan menjaga tanda sumbu horizontal (`invert_for_win32 = false`).

- [ ] **Langkah 2: Jalankan test untuk memastikan gagal (RED)**

Perintah: `cargo test -p windows-runtime input_fabric`
Hasil diharapkan: GAGAL (modul/fungsi belum diimplementasikan).

- [ ] **Langkah 3: Implementasikan `input_fabric.rs`, coalescer + konstanta `window_types.rs`, dan ekspor `lib.rs`**

- Tambahkan `WM_MOUSEHWHEEL = 0x020E`, `RIM_TYPEKEYBOARD = 1`, `RIM_TYPEHID = 2`, serta `MessageQueue::push_or_coalesce_mousemove` (hanya menimpa `self.items.last_mut()` bila `last.message == WM_MOUSEMOVE && last.hwnd == msg.hwnd && last.w_param == msg.w_param`).
- Implementasikan `crates/windows-runtime/src/input_fabric.rs` (`#![no_std]` Rust aman, nol `unsafe`, aritmetika saturating/checked, mengikuti aturan transisi §6.1.1 secara eksak).
- Ekspor `pub mod input_fabric;` di `crates/windows-runtime/src/lib.rs`.

- [ ] **Langkah 4: Jalankan unit test, Miri, dan clippy untuk memastikan lulus (GREEN)**

Perintah: `cargo test -p windows-runtime --quiet && cargo clippy -p windows-runtime --all-targets -- -D warnings && cargo +nightly miri test -p windows-runtime input_fabric`
Hasil diharapkan: LULUS, 0 warning, 0 UB di Miri.

- [ ] **Langkah 5: Commit**

```bash
git add crates/windows-runtime/src/input_fabric.rs crates/windows-runtime/src/window_types.rs crates/windows-runtime/src/lib.rs
git commit -m "feat(windows-runtime): add #![no_std] PointerModeMachine, WM_MOUSEMOVE coalescing, and scroll v8 resolver"
```

---

### Task 2: Wayland `wl_pointer` v8 (`wl_pointer.frame` + `axis_value120`) & `confine_pointer` / `set_cursor_position_hint`

**File:**
- Ubah: `crates/wayland-runner/src/wayland_protocol.rs`
- Ubah: `crates/wayland-runner/src/wayland_client.rs`

**Antarmuka:**
- Mengonsumsi: `windows_runtime::input_fabric::{PointerConstraintMode, ScrollAxisInput, resolve_scroll_delta_120}`
- Menghasilkan:
  - `wayland_protocol`: `WL_SEAT_MAX_VERSION = 8`, `WlPointerListener` (10 callback, `80 byte`), `ZWP_PTR_CONSTRAINTS_CONFINE_POINTER = 2`, `ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT = 1`, `ZWP_CONFINED_PTR_DESTROY = 0`, `ZWP_CONFINED_PTR_SET_REGION = 1`, `ZwpConfinedPointerListener` (`16 byte`), dan `UnstablePointerInterfaces.confined_pointer`.
  - `wayland_client::WaylandInputEvent::PointerAxis { vertical_delta_120: i16, horizontal_delta_120: i16, time_ms: u32 }` (dipancarkan per-frame lewat batching `wl_pointer.frame` dengan fallback `< v5`).
  - `WaylandConnection::apply_pointer_constraint(&mut self, window: &WaylandWindowHandle, mode: PointerConstraintMode, hint_logical_pos: Option<(f64, f64)>) -> bool`.
  - `WaylandConnection::unlock_pointer(&mut self)` (menghancurkan `locked_pointer` maupun `confined_pointer` secara bersih).

- [ ] **Langkah 1: Tulis unit test protokol & transisi constraint yang gagal (RED)**

- Di test `wayland_protocol.rs`, perbarui/tambah assertion:
  - `WL_SEAT_MAX_VERSION == 8`, `size_of::<WlPointerListener>() == 80`, `size_of::<ZwpConfinedPointerListener>() == 16`, `ZWP_PTR_CONSTRAINTS_CONFINE_POINTER == 2`, `ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT == 1`.
  - Verifikasi `UnstablePointerInterfaces::build` menyusun `pointer_constraints.method_count == 3` dengan REQ[2] `confine_pointer` ber-signature `"noo?ou"`, `locked_pointer.method_count == 3` dengan REQ[1] `set_cursor_position_hint` ber-signature `"ff"`, dan `confined_pointer` (`version == 1`, `method_count == 2`, `event_count == 2`).
- Di test `wayland_client.rs`, tambahkan:
  - `wayland_client_pointer_frame_batches_axis_value120_and_falls_back_below_v5`: memberi `on_ptr_axis_value120(axis=0, 120)` + `on_ptr_axis(axis=0, 15*256)` + `on_ptr_frame` -> menghasilkan tepat satu event scroll `vertical_delta_120 == -120` (tanpa duplikasi!), serta memverifikasi scroll horizontal `axis=1`.
  - `wayland_client_constraint_transition_destroys_previous_before_creating_new`: memverifikasi fungsi murni `plan_constraint_transition(current, desired)` selalu menghasilkan `destroy_existing = true` setiap kali berpindah `Locked <-> Confined` atau berganti permukaan target, dan `send_position_hint = true` ketika keluar dari `Locked`.

- [ ] **Langkah 2: Jalankan test untuk memastikan gagal (RED)**

Perintah: `cargo test -p wayland-runner wayland_protocol:: wayland_client::`
Hasil diharapkan: GAGAL (listener lama masih v5/72 byte & belum ada `confined_pointer` / `plan_constraint_transition`).

- [ ] **Langkah 3: Implementasikan `wayland_protocol.rs` v8 + `confined_pointer` dan `wayland_client.rs` batching frame + `apply_pointer_constraint`**

- Perbarui `WL_SEAT_MAX_VERSION = 8`, `WlPointerListener` (menambah `axis_value120`), `ZwpConfinedPointerListener`, dan `UnstablePointerInterfaces::build` sesuai XML `/usr/share/wayland/wayland.xml` dan `/usr/share/wayland-protocols/unstable/pointer-constraints/pointer-constraints-unstable-v1.xml`.
- Di `wayland_client.rs`, tambahkan `PendingPointerFrame` di `RegistryGlobals` (dikuras di `on_ptr_frame`, atau segera dipancarkan bila `pointer_version < 5`), hubungkan `on_ptr_axis_discrete` & `on_ptr_axis_value120`, tambahkan proxy `confined_pointer` + `CONFINED_POINTER_LISTENER`, implementasikan `apply_pointer_constraint` (mengirim `set_cursor_position_hint` sebelum menghancurkan `locked_pointer` saat keluar dari `Locked`, selalu menghancurkan constraint aktif sebelum membuat constraint baru, dan membersihkan `confined_pointer` pada `Drop`).
- Sesuaikan sementara handler `PointerAxis` di `user32_api.rs` agar `wayland-runner` tetap bersih dikompilasi.

- [ ] **Langkah 4: Jalankan test dan clippy untuk memastikan lulus (GREEN)**

Perintah: `cargo test -p wayland-runner wayland_protocol:: wayland_client:: --quiet && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Hasil diharapkan: LULUS, 0 warning.

- [ ] **Langkah 5: Commit**

```bash
git add crates/wayland-runner/src/wayland_protocol.rs crates/wayland-runner/src/wayland_client.rs crates/wayland-runner/src/user32_api.rs
git commit -m "feat(wayland): upgrade wl_pointer to v8 frame/axis_value120 and add confine_pointer + cursor hint"
```

---

### Task 3: Modul Terpisah `crates/wayland-runner/src/input_hub.rs` — `AtomicKeyBitmap` Bebas-Lock, RawInput Terdiskriminasi, & Enumerasi Perangkat

**File:**
- Buat: `crates/wayland-runner/src/input_hub.rs`
- Ubah: `crates/wayland-runner/src/main.rs` (`mod input_hub;`)

**Antarmuka:**
- Mengonsumsi: `windows_runtime::input_fabric::{PointerModeMachine, PointerConstraintMode, RawInputRegFlags, FractionalAccumulator}`, `windows_runtime::window_types::{PointLayout, RectLayout, RIM_TYPEMOUSE, RIM_TYPEKEYBOARD, RIM_TYPEHID, MOUSE_MOVE_RELATIVE}`
- Menghasilkan:
  - `AtomicKeyBitmap`: `new()`, `set_vk(vk: u8, pressed: bool)`, `is_down(vk: u8) -> bool`, `get_async_key_state(vk: u8) -> i16`, `get_key_state(vk: u8) -> i16`, `copy_to_256(&self, dst: &mut [u8; 256])`, `clear_non_locks()`
  - `RawKeyboardLayout` (`16 byte`, `#[repr(C)]`), `RawInputKeyboardLayout` (`40 byte`), `RawInputHidLayout` (`48 byte`), `RawDeviceListEntryLayout` (`16 byte`), `RidDeviceInfoLayout` (`32 byte`) — seluruhnya dilengkapi compile-time `size_of` / `offset_of!` assert.
  - Enum `RawInputPacket` (`Mouse`, `Keyboard`, `Hid`) dengan `byte_size() -> u32` (ter-align 8 byte: `48`, `40`, `48`) dan `write_to(dst: *mut u8)`.
  - `InputHub`: memiliki `pointer_fsm: PointerModeMachine`, `rel_acc: FractionalAccumulator`, `mouse_reg: RawInputRegFlags`, `kbd_reg: RawInputRegFlags`, `hid_reg: RawInputRegFlags`, `raw_input_store: VecDeque<(u64, RawInputPacket)>` (kapasitas 2048), `raw_buffer_queue: VecDeque<RawInputPacket>` (kapasitas 512), `swap_mouse_buttons: bool`.
  - Method: `register_raw_devices`, `push_raw_packet` (dijaga registrasi + pengecekan fokus `RIDEV_INPUTSINK` -> mengembalikan `Option<(u64 /* hraw */, u64 /* w_param */)>`), `read_raw_input_data(hraw, cmd, data, size)`, `drain_raw_input_buffer(data, size, hdr)`, `enumerate_raw_devices(list, count, cb_size, hid_devs)`, `get_raw_device_info_w(hdevice, cmd, data, size, hid_devs)`.

- [ ] **Langkah 1: Tulis unit test yang gagal (RED) di `crates/wayland-runner/src/input_hub.rs`**

Tambahkan 3 test:
1. `input_hub_atomic_key_bitmap_lockfree_press_toggle_and_clear`: menguji `set_vk(0x41, true)` -> `get_async_key_state` mengembalikan `0x8001` (`-32767`), `VK_CAPITAL (0x14)` men-toggle bit 0 saat tekan, dan `clear_non_locks()` mempertahankan bit Caps/Num Lock sambil membersihkan `0x41` serta `VK_LBUTTON (0x01)`.
2. `input_hub_raw_input_buffer_variable_stride_and_ridev_flags`:
   - Mendaftarkan Mouse + Keyboard dengan `RIDEV_NOLEGACY` (`0x30`) -> memverifikasi `mouse_reg.suppress_legacy() == true`.
   - Memasukkan `RawInputPacket::Mouse` (48B) + `RawInputPacket::Keyboard` (40B) -> `drain_raw_input_buffer` menulis `48 + 40 = 88` byte pada offset ter-align 8 byte (`0` dan `48`), mengembalikan jumlah struct **`2`**, memverifikasi `dwType` (`0` lalu `1`) dan `dwSize` (`48` lalu `40`).
   - Boundary: ukuran buffer `32` mengembalikan `u32::MAX`, menulis ukuran yang dibutuhkan `48`, dan menyetel `ERROR_INSUFFICIENT_BUFFER (122)`.
   - `RIDEV_REMOVE` mencabut pendaftaran mouse -> paket mouse berikutnya TIDAK masuk ke `raw_buffer_queue`.
3. `input_hub_raw_device_list_and_info_expose_mouse_and_keyboard`:
   - `enumerate_raw_devices(NULL, &count, 16, &[])` menulis `count == 2` (Mouse `hDevice=1`, Keyboard `hDevice=2`), mengembalikan `0`.
   - `get_raw_device_info_w(1, RIDI_DEVICEINFO, ...)` mengembalikan `32` dengan `dwType == RIM_TYPEMOUSE`; `RIDI_DEVICENAME` mengembalikan path UTF-16 non-kosong.

- [ ] **Langkah 2: Jalankan test untuk memastikan gagal (RED)**

Perintah: `cargo test -p wayland-runner input_hub::`
Hasil diharapkan: GAGAL (modul `input_hub` belum ada).

- [ ] **Langkah 3: Implementasikan `crates/wayland-runner/src/input_hub.rs` dan daftarkan `mod input_hub;` di `main.rs`**

- Pastikan seluruh struct ABI `#[repr(C)]` memiliki compile-time `assert!(size_of::<...>() == ...)`.
- Implementasikan `AtomicKeyBitmap` dengan operasi atomic `Relaxed`/`Acquire`/`Release` (nol mutex pada `GetAsyncKeyState`/`GetKeyState`).
- Terima irisan opsional deskriptor gamepad HID aktif (`&[(u64, u16, u16)]`, kosong di Wave 1, akan disuplai `evdev_hub` di Wave 3) agar Wave 3 langsung terhubung tanpa memecah signature `input_hub`.

- [ ] **Langkah 4: Jalankan test dan clippy untuk memastikan lulus (GREEN)**

Perintah: `cargo test -p wayland-runner input_hub:: --quiet && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Hasil diharapkan: LULUS, 0 warning.

- [ ] **Langkah 5: Commit**

```bash
git add crates/wayland-runner/src/input_hub.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): add InputHub with lock-free AtomicKeyBitmap, variable-stride RawInput, and RIDEV flags"
```

---

### Task 4: Integrasi `InputHub` ke `user32_api.rs` — `ClipCursor` (`Confined`/`Locked`), `GetClipCursor`, `DragDetect`, `SwapMouseButton`, & Jalur Drag Ter-Coalesce

**File:**
- Ubah: `crates/wayland-runner/src/user32_api.rs`

**Antarmuka:**
- Mengonsumsi: `crate::input_hub::{AtomicKeyBitmap, InputHub, RawInputPacket, RawMousePacket, RawKeyboardPacket}`, `crate::wayland_client::WaylandConnection::apply_pointer_constraint`, `windows_runtime::window_types::{WM_MOUSEHWHEEL, MessageQueue::push_or_coalesce_mousemove}`
- Menghasilkan:
  - Simbol Win32 di `resolve_user32_wave3b`: `"GetClipCursor"`, `"DragDetect"`, `"SwapMouseButton"`, `"GetRawInputDeviceList"`, `"GetRawInputDeviceInfoW"`, `"GetRawInputBuffer"`, `"GetRawInputData"`, `"RegisterRawInputDevices"`, `"ClipCursor"`, `"ShowCursor"`, `"SetCursor"`, `"GetCursor"`, `"GetAsyncKeyState"`, `"GetKeyState"`.

- [ ] **Langkah 1: Tulis integration test yang gagal (RED) di `crates/wayland-runner/src/user32_api.rs`**

Tambahkan 3 test:
1. `user32_surface_leave_preserves_capture_and_clip_while_focus_lost_clears`:
   - Menyetel `capture_hwnd = hwnd` dan `ClipCursor(&full_rect)` (`1920×1080` -> `Confined`).
   - Memasukkan `WaylandInputEvent::PointerLeave` -> memverifikasi `capture_hwnd == hwnd` DAN `hub.pointer_fsm.mode() == Confined(full_rect)` (TIDAK terhapus!).
   - Memasukkan `WaylandInputEvent::FocusLost` -> memverifikasi `capture_hwnd == 0`, `hub.pointer_fsm.mode() == Free`, dan `WM_LBUTTONUP` disintesis bila tombol kiri masih tertahan.
2. `user32_confined_clip_cursor_allows_drag_motion_and_get_clip_cursor_returns_rect`:
   - `ClipCursor(&full_rect)` -> `GetClipCursor(&out)` mengembalikan `1` dengan `out == full_rect`.
   - `PointerButton(0x110, true)` + 3× `PointerMotion` -> ter-coalesce menjadi tepat satu `WM_MOUSEMOVE` dengan `MK_LBUTTON` aktif dan koordinat terakhir, sementara `GetAsyncKeyState(0x01)` mengembalikan `< 0` tanpa lock.
3. `user32_horizontal_scroll_emits_wm_mousehwheel_and_ri_mouse_hwheel`:
   - Memasukkan `PointerAxis { vertical_delta_120: 0, horizontal_delta_120: 120, time_ms: 50 }` -> memancarkan `WM_MOUSEHWHEEL (0x020E)` dengan `l_param = pack_point_lparam(cursor_pos)` dan `RawInputPacket::Mouse` dengan `RI_MOUSE_HWHEEL (0x0800)`.

- [ ] **Langkah 2: Jalankan test untuk memastikan gagal (RED)**

Perintah: `cargo test -p wayland-runner user32_surface_leave_preserves_capture user32_confined_clip_cursor_allows_drag user32_horizontal_scroll_emits`
Hasil diharapkan: GAGAL (`PointerLeave` saat ini masih memanggil `unlock_pointer_state`, `GetClipCursor` belum diekspor, `WM_MOUSEHWHEEL` belum ada).

- [ ] **Langkah 3: Refaktor `user32_api.rs` agar mendelegasikan state input ke `InputHub` + `AtomicKeyBitmap`**

- Ganti field duplikat antrean raw-input, `pointer_locked`, `cursor_display_count`, `current_cursor`, `rel_rem_x/y`, dan status tombol di `User32State` dengan `hub: InputHub` + statis `GLOBAL_KEY_BITMAP: AtomicKeyBitmap`.
- Arahkan `user32_get_async_key_state` dan `user32_get_key_state` langsung membaca `GLOBAL_KEY_BITMAP` (nol mutex).
- Hubungkan `user32_clip_cursor` -> `hub.pointer_fsm.set_clip_cursor(...)` -> `conn.apply_pointer_constraint(wl_win, mode, hint_pos)` + `sync_wayland_cursor_visibility`.
- Hubungkan `user32_set_cursor_pos` -> `hub.pointer_fsm.on_set_cursor_pos(x, y, now_ms)` (memicu `Locked(CursorWarp)` + `apply_pointer_constraint` saat heuristik warp FPS terpenuhi).
- Hubungkan `PointerMotion` -> `push_or_coalesce_mousemove` (menghormati `hub.mouse_reg.suppress_legacy()`); `Key` -> `RawInputPacket::Keyboard` saat `kbd_reg.is_registered()`; `PointerAxis` vertikal + horizontal (`WM_MOUSEWHEEL` + `WM_MOUSEHWHEEL` + `RI_MOUSE_WHEEL` + `RI_MOUSE_HWHEEL`); serta `FocusLost` mensintesis `WM_*BUTTONUP` untuk tombol mouse yang masih tertahan selain `WM_KEYUP`.
- Ubah `PointerLeave` agar TIDAK memanggil `unlock_pointer_state` dan TIDAK menghapus `capture_hwnd`/`clip_rect` (perbarui test `PointerLeave` lama yang masih mengasumsikan perilaku lama sambil mencatat rujukan §6.1.1).
- Implementasikan & ekspor `user32_get_clip_cursor`, `user32_drag_detect`, `user32_swap_mouse_button`, serta delegasikan `GetRawInputDeviceList`/`GetRawInputDeviceInfoW`/`GetRawInputBuffer`/`GetRawInputData`/`RegisterRawInputDevices` ke `hub`.

- [ ] **Langkah 4: Jalankan test dan clippy untuk memastikan lulus (GREEN)**

Perintah: `cargo test -p wayland-runner user32_api:: input_hub:: --quiet && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Hasil diharapkan: LULUS, 0 warning.

- [ ] **Langkah 5: Commit**

```bash
git add crates/wayland-runner/src/user32_api.rs
git commit -m "refactor(user32): route mouse, keyboard, ClipCursor, and RawInput through unified InputHub"
```

---

### Task 5: Verifikasi Live End-to-End (`StarRail.exe` Drag Kartu, Kamera 3D, Scroll) & Gerbang Kualitas Wave 1

**File:**
- Verifikasi: `crates/windows-runtime`, `crates/wayland-runner` (ditambah perbaikan TDD tambahan bila pengujian live menemukan detail Win32 lain pada mekanisme drag)

**Antarmuka:**
- Mengonsumsi: Biner release `target/release/win64-wayland-runner`

- [ ] **Langkah 1: Build release & jalankan gerbang otomatis Wave 1**

Perintah:
```bash
RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release -p wayland-runner
cargo test -p portable-executable -p windows-runtime --quiet
cargo +nightly miri test -p portable-executable -p windows-runtime input_fabric
cargo clippy -p windows-runtime --all-targets -- -D warnings
cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings
```
Hasil diharapkan: Seluruh perintah LULUS, 0 warning, 0 error Miri.

- [ ] **Langkah 2: Jalankan `StarRail.exe` live dengan `DXVK_HUD` dan verifikasi bersama pengguna**

Jalankan `win64-wayland-runner` mempertahankan `/tmp/hsr_live` (`user_registry.bin` utuh) dengan `DXVK_HUD` lalu konfirmasi:
1. 0 error `<RI> Failed to get input data` dan 0 crash.
2. Pengguna menguji **klik-tahan-drag kartu hero di Perang Mata Uang (`GridFight`)**, **kamera 3D terkunci (`Locked`)**, **scroll wheel**, serta **Alt / Alt+Tab**.
3. Jika klik-tahan-drag masih gagal pada skenario spesifik, tangkap bukti runtime eksak (mis. catatan transisi `ClipCursor`/`SetCapture`/`DragDetect`/`WM_LBUTTONDOWN` atau inspeksi `llvm-objdump` sesuai `AGENTS.md` §9), kunci perbaikannya via TDD RED->GREEN, commit rapi, dan verifikasi ulang live sebelum menutup Wave 1.
