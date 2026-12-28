<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Milestone 3 Wave 3C — XInput (`evdev`), Relative Mouse/Pointer Lock, & Live Boot `StarRail.exe` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup Milestone 3 dengan menambahkan dukungan controller `xinput1_4.dll` (plus alias `1_3`/`9_1_0`) via Linux `evdev`, protokol Wayland `relative-pointer-unstable-v1` + `pointer-constraints-unstable-v1` untuk kamera 3D, melengkapi 6 simbol OS tersisa pada `AkSoundEngine.dll` & `XInputInterface64.dll`, lalu memverifikasi boot live `StarRail.exe` di atas Wayland + DXVK v3.2.1 dengan prefix tipis dan 3 rule opt-in generik (batas lulus 1A).

**Architecture:** Logika pemetaan evdev → `XINPUT_STATE` dan antrean event raw mouse ditempatkan di crate inti `windows-runtime` (`#![no_std]`, Miri-verified), 6 simbol OS tersisa masuk `linux-host` (`#![no_std]`, nol `libc`), sedangkan I/O `/dev/input/event*` (`ioctl` `EVIOC*`) dan protokol Wayland unstable (`zwp_relative_pointer_manager_v1`, `zwp_pointer_constraints_v1`) diletakkan khusus di `crates/wayland-runner`. Uji live `StarRail.exe` dijalankan dengan prefix terisolasi (tanpa menyalin biner game/DXVK ke git) memakai batas waktu bertahap (15 detik → 60 detik) dan iterasi promosi stub `[STUB]` sesuai jejak aktual.

**Tech Stack:** Rust 2024 (`#![no_std]` inti + `std`/`dlopen` khusus `wayland-runner`), Wayland XML (`relative-pointer-unstable-v1.xml`, `pointer-constraints-unstable-v1.xml`), Linux `evdev` (`input.h` `ioctl`), DXVK v3.2.1 (`/home/budicuy/Faugus/stella-sora/drive_c/windows/system32/{dxgi.dll,d3d11.dll}`), clang/lld-link freestanding PE64 fixtures, Miri nightly, Clippy `-D warnings`.

**Spec:** [2026-12-29-milestone3-starrail-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone3-starrail-design.md)

## Global Constraints

- **Isolasi repo:** Dilarang memodifikasi atau menyalin kode dari `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`. Jangan pernah meng-commit biner berhak cipta (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`, `dxgi.dll`, `d3d11.dll`).
- **Penamaan & copyright:** Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, biner, `Cargo.toml`, komentar, atau output CLI (kecuali nama folder root dan header tepat baris 1 `// Copyright (c) budicuy by dolphin developer 2026` pada setiap berkas `.rs`).
- **Kualitas & keamanan Rust:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`/`.expect()` di 4 crate inti, `dead_code = "deny"`, komentar bergaya Linux kernel-doc pada API publik dan `// SAFETY:` di atas setiap blok `unsafe`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]`, struct ABI `#[repr(C)]` fixed-width (`u8`/`u16`/`u32`/`u64`/`i16`/`i32`/`i64`) + compile-time `size_of!`/`offset_of!` asserts, enum pengganti multi-`bool`, `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance (`addr()`/`with_exposed_provenance`), inline-first `[T; N]` / `SmallVec`.
- **Kemurnian 4 crate inti:** `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner` wajib tetap `#![no_std]`, bebas `std`/`libc`/`wayland`/`vulkan`/`pipewire`/`ssl`/`crypto`, Miri-verified (`portable-executable` + `windows-runtime`), **NTSync-only** (`/dev/ntsync`, tanpa Fsync/Esync), dan **Wayland-only** (tanpa X11).
- **Nol hardcode game:** Tidak ada percabangan berdasarkan `"StarRail.exe"` atau nama game apa pun. Seluruh perilaku opt-in memakai flag generik (`--emulate-parent-process`, `--block-first-net-req`, `--stub-wintrust`).
- **Batas selesai Wave 3C (keputusan user 1A):** Apabila `StarRail.exe` berhasil boot hingga presentasi frame DX11 di Wayland / layar judul dengan audio PipeWire, XInput, jaringan, dan 3 rule opt-in aktif, lalu login terhenti khusus karena `zf_cef.dll` atau penolakan server akibat ketiadaan `HoYoKProtect.sys`, maka Milestone 3 dinyatakan lulus & ditutup dan blocker dicatat untuk Milestone 4.

## Review Focus

1. **Izin & hot-unplug `/dev/input/event*`:** Jika direktori `/dev/input` tidak terbaca (`EACCES`) atau perangkat dicabut (`ENODEV`/`EIO`), `XInputGetState` wajib mengembalikan `ERROR_DEVICE_NOT_CONNECTED` (`1167`) tanpa panic/hang dan membersihkan slot perangkat sehingga slot dapat dipakai ulang — diuji di Task 3.
2. **Sumbu analog `evdev` → `XINPUT_GAMEPAD` (inversi Y & rentang non-standar):** Sumbu Y evdev berlawanan arah dari XInput (`+32767` = atas di XInput) dan `ABS_Z`/`ABS_RZ` bisa memiliki rentang `(min, max)` bukan `(0, 255)`; nilai `i32::MIN` tidak boleh overflow — diuji di Task 1.
3. **Pelepasan pointer lock otomatis:** Jika compositor mengirim `FocusLost` (`wl_keyboard.leave` / `wl_pointer.leave`), guest memanggil `ClipCursor(NULL)`, atau `DestroyWindow` menghancurkan `HWND` yang sedang terkunci, proxy `zwp_locked_pointer_v1` dan `zwp_relative_pointer_v1` wajib dihancurkan agar kursor desktop Wayland tidak macet — diuji di Task 4.
4. **Compositor tanpa global `relative-pointer` / `pointer-constraints`:** Saat compositor tidak mengiklankan salah satu global unstable v1 tersebut, `ClipCursor` dan `RegisterRawInputDevices` tetap kembali `TRUE` secara aman (fallback ke pointer absolut biasa tanpa crash) — diuji di Task 4.
5. **Resolusi `vulkan-1.dll` builtin-over-disk & XInput ordinal `#100`:** `StarRail_Data/Plugins/x86_64/vulkan-1.dll` (823 KB) wajib selalu kalah dari builtin `vulkan-1.dll` host, dan `GetProcAddress(xinput, (LPCSTR)100)` wajib mengembalikan `XInputGetStateEx` (dengan bit Guide `0x0400`) — diuji di Task 3 & Task 5.

---

### Task 1: `windows-runtime` — Tipe XInput, Pemetaan `evdev`, `RawMouseEvent` Queue, & `SymbolRegistry::wave_three_c()`

**Files:**
- Create: `crates/windows-runtime/src/xinput_types.rs`
- Create: `crates/windows-runtime/src/wave3c_symbols.rs`
- Modify: `crates/windows-runtime/src/window_types.rs` (tambah `RawMouseEvent` & `RawMouseQueue` inline-first)
- Modify: `crates/windows-runtime/src/symbol_registry.rs` (tambah `SymbolId::WaveThreeC(u16)`, `SymbolId::WaveThreeCOrdinal(u16)`, `SymbolRegistry::wave_three_c()`)
- Modify: `crates/windows-runtime/src/lib.rs` (re-export modul & konstanta baru)

**Interfaces:**
- Consumes: `SymbolEntry`, `OrdinalSymbolEntry`, `SymbolId`, `SymbolRegistry::wave_three_b()`
- Produces:
  - `windows_runtime::xinput_types`:
    - `ERROR_DEVICE_NOT_CONNECTED: u32 = 1167`, `ERROR_EMPTY: u32 = 4306`, `ERROR_SUCCESS: u32 = 0`
    - `XINPUT_MAX_USERS: usize = 4`
    - `XINPUT_GAMEPAD_DPAD_UP..=XINPUT_GAMEPAD_Y` + `XINPUT_GAMEPAD_GUIDE: u16 = 0x0400`
    - `#[repr(C)] XInputGamepadLayout` (`12` byte fixed-width)
    - `#[repr(C)] XInputStateLayout` (`16` byte fixed-width)
    - `#[repr(C)] XInputVibrationLayout` (`4` byte fixed-width)
    - `#[repr(C)] XInputCapabilitiesLayout` (`20` byte fixed-width)
    - `#[repr(C)] XInputBatteryInfoLayout` (`2` byte fixed-width)
    - `#[repr(C)] EvdevAxisRange { min: i32, max: i32 }` + `normalize_axis_i16(value: i32, range: EvdevAxisRange, invert_y: AxisPolarity) -> i16` + `normalize_trigger_u8(value: i32, range: EvdevAxisRange) -> u8`
    - `#[derive(Clone, Copy)] AxisPolarity { Normal, Inverted }` (enum pengganti `bool`)
    - `GamepadButtonState` + `apply_evdev_key(&mut self, code: u16, pressed: bool)` + `apply_evdev_hat(&mut self, hat_x: i32, hat_y: i32)` + `to_xinput_state(&self, packet_number: u32, include_guide: GuideButtonMask) -> XInputStateLayout`
    - `#[derive(Clone, Copy)] GuideButtonMask { Standard, IncludeGuide }` (enum pengganti `bool`)
  - `windows_runtime::window_types::{RawMouseEvent, RawMouseQueue, WM_INPUT, RIM_TYPEMOUSE, MOUSE_MOVE_RELATIVE}`
  - `windows_runtime::symbol_registry::{WAVE_THREE_C_SYMBOLS, SymbolRegistry::wave_three_c()}` mencakup seluruh Wave 3B + 6 simbol OS baru (`kernel32.dll`: `SetThreadAffinityMask`, `SetHandleCount`, `HeapSetInformation`, `GetVersion`, `HeapDestroy`; `setupapi.dll`: `SetupDiGetDeviceInstanceIdW`) + simbol `xinput1_4.dll` / `xinput1_3.dll` / `xinput9_1_0.dll` (`XInputGetState`, `XInputSetState`, `XInputGetCapabilities`, `XInputEnable`, `XInputGetBatteryInformation`, `XInputGetDSoundAudioDeviceGuids`, `XInputGetKeystroke`, serta ordinal `#100` `XInputGetStateEx` dan `#101..#103` bila dibutuhkan).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `xinput_types.rs`:
  - `xinput_abi_layouts_and_evdev_axis_normalization_cover_extremes`: verifikasi `size_of` (`12`, `16`, `4`, `20`, `2`), `normalize_axis_i16` pada `min`/`mid`/`max`/`i32::MIN`/degenerate `min == max`, inversi `AxisPolarity::Inverted` (nilai kecil → `+32767`, nilai besar → `-32768`), `normalize_trigger_u8` pada rentang non-standar `(-32768, 32767)` dan `(0, 1023)`.
  - `xinput_evdev_button_hat_and_guide_mask_map_accurately`: tekan `BTN_SOUTH` (`0x130`), `BTN_EAST` (`0x131`), `BTN_START` (`0x13b`), `BTN_MODE` (`0x13c`), dan `ABS_HAT0X=-1`/`ABS_HAT0Y=1`; verifikasi `GuideButtonMask::Standard` menyembunyikan `0x0400` sedangkan `GuideButtonMask::IncludeGuide` (`#100`) menyertakannya.
- `window_types.rs`:
  - `raw_mouse_queue_records_relative_deltas_and_clamps_overflow`: dorong > 64 event, pastikan FIFO tetap utuh tanpa panic dan `drain_accumulated()` menjumlahkan `(dx, dy)` dengan saturasi `i32`.
- `wave3c_symbols.rs` / `symbol_registry.rs`:
  - `symbol_registry_wave_three_c_covers_all_wave_three_b_plus_six_os_and_xinput`: pastikan 6 simbol sisa `AkSoundEngine.dll`/`XInputInterface64.dll` serta seluruh simbol + ordinal `#100` `xinput1_4`/`1_3`/`9_1_0` berstatus `Ready`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p windows-runtime -- xinput_types raw_mouse_queue symbol_registry_wave_three_c`
Expected: FAIL (modul dan simbol belum ada).

- [ ] **Step 3: Implementasikan `xinput_types.rs`, `wave3c_symbols.rs`, perluasan `window_types.rs`, `symbol_registry.rs`, dan `lib.rs`**

Pastikan semua tipe memakai `#[repr(C)]` fixed-width + `const` asserts dan nol `as` narrowing tanpa cek. Gunakan `pub static` untuk tabel array besar agar bebas `clippy::large_const_arrays`.

- [ ] **Step 4: Jalankan test `windows-runtime`, Miri, dan Clippy**

Run:
```bash
cargo test -p windows-runtime && \
cargo +nightly miri test -p windows-runtime -- xinput_types window_types && \
cargo clippy -p windows-runtime --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/
git commit -m "feat(windows-runtime): add XInput evdev mapping, RawMouseQueue, and Wave 3C symbol registry"
```

---

### Task 2: `linux-host` — Penutupan 6 Simbol Sisa `AkSoundEngine.dll` & `XInputInterface64.dll`

**Files:**
- Modify: `crates/linux-host/src/kernel32_wave3a.rs` (tambah `SetThreadAffinityMask`, `SetHandleCount`, `HeapSetInformation`, `GetVersion`, `HeapDestroy`)
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (tambah `SetupDiGetDeviceInstanceIdW`)
- Modify: `crates/linux-host/src/win64_api.rs` (routing bila lookup melalui `resolve_kernel32_symbol`)

**Interfaces:**
- Consumes: `SymbolRegistry::wave_three_c()` (Task 1), `define_traced_stub!`, `Handle::PROCESS_HEAP_HANDLE`
- Produces:
  - `kernel32.dll`:
    - `SetThreadAffinityMask(thread: u64, mask: u64) -> u64` (mengembalikan mask sebelumnya / `1` bila valid)
    - `SetHandleCount(number: u32) -> u32` (mengembalikan `number`)
    - `HeapSetInformation(heap: u64, info_class: u32, info: *const u8, len: u64) -> i32` (mengembalikan `1`)
    - `GetVersion() -> u32` (Windows 10 build 19045 kompatibel: `0x4A65_000A`, konsisten dengan `GetVersionExW`)
    - `HeapDestroy(heap: u64) -> i32` (tolak `PROCESS_HEAP_HANDLE` dengan `0`, selain itu `1`)
  - `setupapi.dll`:
    - `SetupDiGetDeviceInstanceIdW` via `define_traced_stub!` (`StubReturnKind::Win32Error(122)`)

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `kernel32_wave3a.rs`: `wave3c_kernel32_and_setupapi_extras_resolve_and_behave_safely` — verifikasi ke-6 simbol teresolusi non-nol, `SetHandleCount(512) == 512`, `HeapSetInformation` mengembalikan `1`, `GetVersion()` mengembalikan major `10` (`version & 0xFF == 10`), `HeapDestroy(PROCESS_HEAP_HANDLE.0) == 0`, `SetThreadAffinityMask(0, 0x3) == 1`, dan `SetupDiGetDeviceInstanceIdW` mengembalikan `0` dengan `ERROR_INSUFFICIENT_BUFFER` (`122`).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- wave3c_kernel32_and_setupapi_extras`
Expected: FAIL (simbol belum ada).

- [ ] **Step 3: Implementasikan ke-6 handler di `kernel32_wave3a.rs` dan `os_builtins_wave3a.rs`**

Seluruh handler memakai tipe fixed-width `extern "win64"`, `// SAFETY:` bila menyentuh pointer, dan komentar ringkas Linux kernel-doc.

- [ ] **Step 4: Verifikasi unit test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add remaining 6 AkSoundEngine and XInputInterface64 OS symbols"
```

---

### Task 3: `wayland-runner` — Builtin `xinput1_4.dll` (Alias `1_3` / `9_1_0`) via Linux `evdev`

**Files:**
- Create: `crates/wayland-runner/src/xinput_api.rs`

**Interfaces:**
- Consumes: Task 1 (`XInputStateLayout`, `XInputVibrationLayout`, `XInputCapabilitiesLayout`, `XInputBatteryInfoLayout`, `EvdevAxisRange`, `AxisPolarity`, `GamepadButtonState`, `GuideButtonMask`, `ERROR_DEVICE_NOT_CONNECTED`, `ERROR_EMPTY`, `ERROR_SUCCESS`, `XINPUT_MAX_USERS`), `DynamicLibrary` (tidak perlu — pakai `std::fs::File` + `std::os::unix::io::AsRawFd` + `unsafe extern "C" fn ioctl`)
- Produces:
  - `wayland_runner::xinput_api::BUILTIN_XINPUT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001D)`
  - `wayland_runner::xinput_api::resolve_xinput_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>`
  - Melayani nama: `XInputGetState`, `XInputSetState`, `XInputGetCapabilities`, `XInputEnable`, `XInputGetBatteryInformation`, `XInputGetDSoundAudioDeviceGuids`, `XInputGetKeystroke`
  - Melayani ordinal: `#2` (`XInputGetState`), `#3` (`XInputSetState`), `#4` (`XInputGetCapabilities`), `#5` (`XInputEnable`), `#7` (`XInputGetBatteryInformation`), `#100` (`XInputGetStateEx`, `GuideButtonMask::IncludeGuide`)

- [ ] **Step 1: Verifikasi offset struct `input_event` (24B), `input_absinfo` (24B), `ff_effect` (48B), dan nomor `EVIOC*` terhadap `/usr/include/linux/input.h` (sudah di-probe: `EVIOCGBIT_EV=0x80084520`, `EVIOCGBIT_KEY=0x80604521`, `EVIOCGBIT_ABS=0x80084523`, `EVIOCGBIT_FF=0x80104535`, `EVIOCGABS_0=0x80184540`, `EVIOCSFF=0x40304580`, `EVIOCRMFF=0x40044581`), lalu tulis unit test RED**

- `xinput_api.rs`:
  - `xinput_resolves_named_symbols_and_ordinal_100_guide_button`: pastikan seluruh nama + ordinal `#2/#3/#4/#5/#7/#100` teresolusi dan alamat `#100` berbeda dari `XInputGetState`.
  - `xinput_returns_not_connected_safely_for_invalid_user_and_missing_devices`: `user_index >= 4` → `ERROR_DEVICE_NOT_CONNECTED` (`1167`); `null` out pointer → `ERROR_BAD_ARGUMENTS` (`160`) / aman tanpa crash; saat scan direktori kosong atau non-readable (`EACCES`), `XInputGetState(0, &mut state)` mengembalikan `ERROR_DEVICE_NOT_CONNECTED`.
  - `xinput_disconnect_cleans_slot_and_enforces_abi_sizes`: verifikasi `size_of` struct Linux `InputEventLayout` (`24`), `InputAbsInfoLayout` (`24`), `FfEffectLayout` (`48`), serta helper `disconnect_slot_if_error(slot, errno)` membersihkan slot pada `ENODEV`/`EIO` (Review Focus #1).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner -- xinput_api`
Expected: FAIL (modul belum ada).

- [ ] **Step 3: Implementasikan `crates/wayland-runner/src/xinput_api.rs`**

- Buka `/dev/input/event*` dalam mode `O_RDWR | O_NONBLOCK` (fallback `O_RDONLY | O_NONBLOCK` bila tidak punya izin tulis untuk FF rumble).
- Deteksi gamepad nyata: wajib mendukung `EV_KEY` + `EV_ABS` + minimal `BTN_SOUTH` (`0x130`) atau `BTN_GAMEPAD` + `ABS_X`/`ABS_Y`, agar keyboard/mouse tidak salah terdeteksi sebagai controller.
- Simpan `packet_number` yang bertambah hanya saat state tombol/sumbu berubah; terapkan `AxisPolarity::Inverted` pada `ABS_Y`/`ABS_RY`.
- `XInputSetState`: unggah/update efek `FF_RUMBLE` (`strong_magnitude`, `weak_magnitude`) melalui `EVIOCSFF` + tulis `InputEventLayout { event_type: EV_FF, code: id, value: 1 }` bila perangkat mendukung `EV_FF`; bila read-only/tidak mendukung, kembalikan `ERROR_SUCCESS` tanpa panic.
- Throttled rescan (mis. setiap 2 detik saat slot kosong) agar tidak memindai `/dev/input` 60 kali per detik.

- [ ] **Step 4: Verifikasi unit test `wayland-runner` dan Clippy**

Run:
```bash
cargo test -p wayland-runner -- xinput_api && \
cargo clippy -p wayland-runner --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/wayland-runner/src/xinput_api.rs
git commit -m "feat(wayland-runner): add evdev-backed xinput1_4 builtin with aliases and ordinal 100"
```

---

### Task 4: `wayland-runner` — Wayland `relative-pointer-unstable-v1` + `pointer-constraints-unstable-v1` & Integrasi `USER32` (`ClipCursor`, RawInput, `PeekMessageW`)

**Files:**
- Modify: `crates/wayland-runner/src/wayland_protocol.rs` (tambah interface & listener statis `zwp_relative_pointer_manager_v1`, `zwp_relative_pointer_v1`, `zwp_pointer_constraints_v1`, `zwp_locked_pointer_v1` sesuai XML sistem v1)
- Modify: `crates/wayland-runner/src/wayland_client.rs` (bind global opsional, tambah `WaylandInputEvent::RelativeMotion { dx_unaccel, dy_unaccel, time_ms }`, `lock_pointer(&mut self, window: &WaylandWindowHandle) -> bool`, `unlock_pointer(&mut self)`)
- Modify: `crates/wayland-runner/src/user32_api.rs` (hubungkan `ClipCursor`, `RegisterRawInputDevices`, `GetRawInputData`, `ShowCursor`, auto-unlock pada `FocusLost`/`DestroyWindow`, tambah alias `PeekMessageW`, perbaiki `user32_wsprintf_w` null-termination, dan perbarui komentar header)

**Interfaces:**
- Consumes: Task 1 (`RawMouseEvent`, `RawMouseQueue`, `WM_INPUT`, `RIM_TYPEMOUSE`, `MOUSE_MOVE_RELATIVE`), XML `/usr/share/wayland-protocols/unstable/{relative-pointer,pointer-constraints}/*.xml`
- Produces:
  - `wayland_protocol::{ZwpRelativePointerListener, ZwpLockedPointerListener, UnstablePointerInterfaces}`
  - `wayland_client::WaylandInputEvent::RelativeMotion { dx_unaccel: f64, dy_unaccel: f64, time_ms: u32 }`
  - `wayland_client::WaylandConnection::{lock_pointer, unlock_pointer, is_pointer_locked}`
  - `user32_api`: `ClipCursor` mengaktifkan/melepas lock pointer Wayland secara aman (Review Focus #3 & #4), `GetRawInputData` mengisi struct ABI `#[repr(C)] RawInputMouseLayout` (`48` byte Win64), dan `PeekMessageW` teresolusi.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `wayland_protocol.rs`: `wayland_protocol_unstable_pointer_interfaces_match_xml_v1` — verifikasi `ZwpRelativePointerListener` (8B, 1 event `relative_motion` signature `"uuuffff"`), `ZwpLockedPointerListener` (16B, 2 event `locked`/`unlocked`), serta `lock_pointer` request signature `"noo?ou"`.
- `user32_api.rs`:
  - `user32_raw_input_mouse_and_clip_cursor_fallback_without_compositor_globals`: daftarkan perangkat mouse via `RegisterRawInputDevices`, suntikkan delta relatif `(12, -7)` ke antrean, panggil `GetRawInputData(..., RID_INPUT, ...)`, pastikan `RawInputMouseLayout` terisi `l_last_x == 12`, `l_last_y == -7`, `us_flags == MOUSE_MOVE_RELATIVE`; pastikan `ClipCursor(rect)` tanpa global compositor tetap kembali `1` dan `ClipCursor(NULL)` melepas state lock tanpa panic (Review Focus #4).
  - `user32_focus_loss_and_destroy_window_release_pointer_lock`: aktifkan state lock pada `HWND`, kirim `FocusLost` lalu verifikasi state terkunci menjadi `false`; ulangi dengan `DestroyWindow(hwnd)` (Review Focus #3).
  - `user32_peek_message_w_resolves_and_wsprintf_w_terminates`: pastikan `PeekMessageW` teresolusi dan `wsprintfW` selalu menulis terminator `0` pada buffer sepanjang 512 unit.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner -- wayland_protocol user32_raw_input user32_focus_loss user32_peek_message_w`
Expected: FAIL (interface/listener dan fungsi belum ada).

- [ ] **Step 3: Implementasikan interface Wayland v1, lock/unlock di `wayland_client.rs`, dan integrasi `user32_api.rs`**

- Pastikan `on_relative_motion` membagi `wl_fixed_t` `dx_unaccel`/`dy_unaccel` dengan `256.0`.
- `lock_pointer` memakai `lifetime = 2` (`PERSISTENT`) atau `1` (`ONESHOT` saat fokus aktif), `region = null` (seluruh permukaan).
- `unlock_pointer` menghancurkan `locked_pointer` dan `relative_pointer` dengan `WL_MARSHAL_FLAG_DESTROY` sebelum `seat` atau `wl_surface` dihancurkan di `Drop` / `destroy_window`.
- Catat `#[repr(C)] RawInputHeaderLayout` (24B) + `RawMouseLayout` (24B) = `RawInputMouseLayout` (48B) dengan `const` asserts.

- [ ] **Step 4: Verifikasi seluruh unit test `wayland-runner` dan Clippy**

Run:
```bash
cargo test -p wayland-runner && \
cargo clippy -p wayland-runner --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/wayland-runner/
git commit -m "feat(wayland-runner): add relative-pointer and pointer-constraints v1 for 3D camera raw input"
```

---

### Task 5: Wiring Wave 3C, Fixture PE64 Freestanding, Uji Live `StarRail.exe`, & Final Review

**Files:**
- Modify: `crates/wayland-runner/src/main.rs` (deklarasi `mod xinput_api;`, registrasi alias `xinput1_4.dll`, `xinput1_3.dll`, `xinput9_1_0.dll`, dan `SymbolRegistry::wave_three_c()` pada `inspect`)
- Modify: `crates/executable-runner/src/main.rs` (`inspect` memakai `SymbolRegistry::wave_three_c()`)
- Create: `fixtures/windows-m3/xinput_m3.def` & `fixtures/windows-m3/wave3c_xinput_pointer_test.c`
- Modify: `fixtures/windows-m3/build_m3_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs` (tambah E2E test Wave 3C + uji `vulkan-1.dll` builtin-over-disk)
- Create: `docs/superpowers/reports/2026-12-29-milestone3-wave3c-report.md`

**Interfaces:**
- Consumes: Task 1–4 (`SymbolRegistry::wave_three_c()`, 6 simbol OS baru, `xinput_api`, `wayland_client::lock_pointer`/`unlock_pointer`, `user32_api` `ClipCursor`/`GetRawInputData`/`PeekMessageW`)
- Produces:
  - Fixture PE64 `wave3c_xinput_pointer_test.exe` memverifikasi end-to-end:
    - `LoadLibraryA("xinput1_4.dll")`, `LoadLibraryA("xinput1_3.dll")`, `LoadLibraryA("xinput9_1_0.dll")` mengembalikan handle builtin non-nol.
    - `GetProcAddress(hXInput, (LPCSTR)100)` (`XInputGetStateEx`) teresolusi non-nol dan berbeda dari `XInputGetState`.
    - `XInputGetState(0, &state)` mengembalikan `0` atau `1167` (`ERROR_DEVICE_NOT_CONNECTED`) tanpa crash; `XInputGetState(4, &state)` mengembalikan `1167`.
    - `RegisterRawInputDevices` + `ClipCursor(&rect)` + `GetRawInputData` + `ClipCursor(NULL)` + `ShowCursor(0)`/`ShowCursor(1)` sukses aman.
    - `SetThreadAffinityMask`, `SetHandleCount`, `HeapSetInformation`, `GetVersion`, `HeapDestroy(PROCESS_HEAP)` bekerja sesuai kontrak.
    - `PASS: wave3c-complete` + exit code `0`.

- [ ] **Step 1: Wire `wave_three_c` dan alias `xinput*` di runner, lalu bangun fixture PE64 Wave 3C**

- Tambahkan `mod xinput_api;` dan 3 `BuiltinRegistration` (`"xinput1_4.dll"`, `"xinput1_3.dll"`, `"xinput9_1_0.dll"`).
- Buat `xinput_m3.def` (termasuk `XInputGetState`, `XInputSetState`, `XInputGetCapabilities`, `XInputEnable`, `XInputGetStateEx @100 NONAME`) dan `wave3c_xinput_pointer_test.c`.
- Perbarui `build_m3_fixtures.sh` dan jalankan `bash fixtures/windows-m3/build_m3_fixtures.sh`.

- [ ] **Step 2: Tambah integration test E2E di `crates/executable-runner/tests/end_to_end.rs`**

- `wave_three_c_xinput_and_pointer_lock_fixture_passes_e2e`: menjalankan `win64-wayland-runner run` pada `wave3c_xinput_pointer_test.exe`, memastikan exit `0` dan stdout memuat `"PASS: wave3c-complete"`.
- `wave_three_c_vulkan_builtin_overrides_local_disk_dll`: letakkan berkas dummy bukan-PE bernama `vulkan-1.dll` di direktori prefix sementara dan pastikan `dx11_triangle_test.exe` atau `inspect`/loader tetap memakai builtin `vulkan-1.dll` tanpa error format PE (Review Focus #5).

- [ ] **Step 3: Jalankan seluruh gerbang kualitas sebelum uji live HSR**

Run:
```bash
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo build --release --workspace && \
for f in StarRail.exe UnityPlayer.dll GameAssembly.dll mhypbase.dll StarRail_Data/Plugins/x86_64/AkSoundEngine.dll StarRail_Data/Plugins/x86_64/XInputInterface64.dll; do
  echo "=== $f ==="
  ./target/release/win64-wayland-runner inspect "/mnt/SSD_Data/GAME/HSR/$f" | grep -E "MISSING|Summary"
done
```
Expected:
- `cargo test --workspace`: 100% PASS.
- Miri: 100% PASS.
- Clippy `-D warnings`: 0 warning.
- `UnityPlayer.dll`, `GameAssembly.dll`, `AkSoundEngine.dll`, `XInputInterface64.dll`: **`0 missing`**.
- `StarRail.exe`: **`0 missing` OS** (hanya `UnityPlayer.dll!UnityMain`).
- `mhypbase.dll`: **`0 missing` OS** (hanya `dxgi.dll!CreateDXGIFactory`).

- [ ] **Step 4: Uji boot live `StarRail.exe` bertahap (15 detik → 60 detik) & 1 pass promosi stub terarah**

1. Buat prefix sementara bersih di `/tmp/hsr_m3_prefix` (tanpa menyalin file ke git), salin read-only `dxgi.dll` dan `d3d11.dll` dari `/home/budicuy/Faugus/stella-sora/drive_c/windows/system32/` ke `/tmp/hsr_m3_prefix/drive_c/windows/system32/`.
2. Jalankan uji singkat 15 detik terlebih dahulu untuk menangkap crash/stub awal secara cepat:
```bash
timeout 15s env WIN64_PREFIX=/tmp/hsr_m3_prefix \
  WIN64_PARENT_PROCESS=steam.exe \
  BLOCK_FIRST_REQ=1 \
  STUB_WINTRUST=1 \
  ./target/release/win64-wayland-runner run \
  --drive=D=/mnt/SSD_Data/GAME/HSR \
  --trace-module=dxgi,d3d11,wintrust,ws2_32,winhttp,xinput1_4 \
  /mnt/SSD_Data/GAME/HSR/StarRail.exe > /tmp/hsr_m3_15s.log 2>&1; echo "RC=$?"
```
3. Diagnosa log (`/tmp/hsr_m3_15s.log`): perbaiki/promosikan simbol `[STUB]` atau missing import runtime yang benar-benar memblokir boot ke `UnityPlayer` → DX11 → window Wayland (maks 1 iterasi terfokus dengan test regresi RED→GREEN untuk tiap perbaikan kode).
4. Setelah uji 15 detik bebas crash awal, jalankan uji 60 detik dan tangkap bukti log (`[AUDIO]`, `[STUB]`, presentasi DXVK/Wayland, serta titik berhenti aktual — termasuk apakah berhenti di `zf_cef.dll` atau `HoYoKProtect.sys` sesuai kriteria lulus 1A).
5. Pastikan tidak ada proses zombie tertinggal (`ps`), lalu bersihkan `/tmp/hsr_m3_prefix` jika sudah selesai.

- [ ] **Step 5: Tulis laporan akhir Wave 3C, audit statis `AGENTS.md`, commit, dan lakukan whole-branch final review `pro`**

- Tulis `docs/superpowers/reports/2026-12-29-milestone3-wave3c-report.md` (hasil test, Miri, ukuran `win64-runner` statis `readelf -d`, audit HSR, log ringkas boot live `StarRail.exe`, dan daftar blocker terstruktur menuju Milestone 4 bila berhenti di `zf_cef.dll` / `HoYoKProtect.sys`).
- Jalankan audit statis `AGENTS.md` (0 `#[allow]`, 0 `.unwrap()`/`.expect()` inti, 0 `dolphin`/`shadow` bocor, 0 `libc`/grafis di 4 crate inti).
- Commit:
```bash
git add crates/ fixtures/windows-m3/ docs/superpowers/plans/2026-12-29-milestone3-wave3c-xinput-pointer-lock-hsr-boot.md docs/superpowers/reports/2026-12-29-milestone3-wave3c-report.md
git commit -m "feat(m3-wave3c): add XInput evdev, Wayland pointer lock, and live StarRail.exe boot verification"
```
- Lanjutkan dengan final whole-branch review `pro` atas rentang `6056bab..HEAD` (atau seluruh M3 bila diperlukan).

---
