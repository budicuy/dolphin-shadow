# Rencana Implementasi Wave 3 Input Fabric: Unified `inotify` + `evdev` Gamepad Hub, DirectInput 8, & HID/SetupAPI

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Membangun satu sumber kebenaran gamepad berbasis `inotify` + `evdev` pull-driven (`EvdevHub`) tanpa thread latar belakang tambahan, lalu memproyeksikannya ke XInput (`xinput1_4`/`1_3`/`9_1_0`), DirectInput 8 (`dinput8.dll` COM vtable penuh), serta HID/SetupAPI (`hid.dll` 19 simbol + `setupapi.dll` + `linux-host::HidDeviceHook` dengan dukungan `ReadFile` sinkron & `FILE_FLAG_OVERLAPPED`) serta mengintegrasikan RawInput HID ke `InputHub`.

**Architecture:** `crates/windows-runtime/src/hid_gamepad.rs` (`#![no_std]`, Miri-verified) menjadi model kanonik gamepad 8 slot, struct ABI tetap (`DIMOUSESTATE*`, `DIJOYSTATE*`, `DIDEVICEINSTANCE*`, `HIDD_ATTRIBUTES`, `HIDP_*`), serta encoder/decoder laporan HID 16-byte kanonik dan output rumble 8-byte kanonik. `crates/linux-host/src/hid_hook.rs` (`#![no_std]`) menyediakan seam opsional `HidDeviceHook` pada `RunnerOptions` untuk `CreateFile{A,W}`, `ReadFile`, `WriteFile`, `GetOverlappedResult`, `CancelIo`, `CancelIoEx`, dan `CloseHandle`. `crates/wayland-runner` mengimplementasikan `evdev_hub.rs` (`inotify` + `evdev` + `FF_RUMBLE`), merefaktor `xinput_api.rs`, menambahkan `dinput8_api.rs`, `hid_api.rs`, `setupapi_hid_api.rs`, dan menghubungkannya ke `input_hub.rs` serta `main.rs` lewat `extra_builtins` (dengan fallback ke resolver `linux-host` agar nol regresi simbol Wave 5B).

**Tech Stack:** Rust `#![no_std]` (`windows-runtime`, `linux-host`), Rust `std` (`wayland-runner`), Linux kernel UAPI (`inotify_init1`, `inotify_add_watch`, `evdev` ioctl `EVIOCG*`/`EVIOCSFF`, `poll`), Miri (`cargo +nightly miri test`), `cargo clippy`, `mold`.

**Spec:** [2026-12-30-universal-input-fabric-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-universal-input-fabric-design.md) (§5.1, §6.3.1, §6.3.2, §6.3.3, §8)

## Global Constraints

- Arsitektur 100% clean-room murni buatan sendiri tanpa komponen, driver virtual, atau kode dari lapisan kompatibilitas eksternal mana pun.
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]`, nol `std`, nol `libc`, nol dependency baru, nol `.unwrap()`/`.expect()`, nol `#[allow(...)]`/`#![allow(...)]`, `dead_code = "deny"`.
- Hanya `wayland-runner` yang memakai `std` dan syscall/FFI host Linux (`inotify`, `evdev`, `poll`).
- Header baris 1 wajib persis: `// Copyright (c) budicuy by dolphin developer 2026`.
- Nol kata terlarang (`dolphin`/`shadow` di luar header baris 1 dan path folder root; nol penyebutan merek lapisan kompatibilitas eksternal dalam dokumen/komentar).
- Seluruh struct ABI Windows & Linux wajib `#[repr(C)]` fixed-width dengan `const _: () = assert!(size_of::<...>() == ...)` dan `offset_of!`.
- Disiplin lock §5.1 wajib dipatuhi: urutan `USER32_STATE` -> `GDI_BITMAP_TABLE` -> `EVDEV_HUB`, **nol** thread latar belakang terpisah pada `EvdevHub` (pull-driven), dan **nol** lock ditahan saat memanggil callback guest (`EnumDevices`, `EnumObjects`, `WndProc`).
- Dilarang hardcode nama game, VID/PID khusus satu judul game, atau membuka `/dev/hidraw*`.
- Jangan menyentuh repo referensi eksternal maupun `/mnt/SSD_Data/GAME/HSR`, jangan commit biner game/DXVK, jangan push ke remote.
- Setiap modul baru di `windows-runtime` wajib lulus `cargo +nightly miri test -p portable-executable -p windows-runtime`.

## Review Focus

1. **Pencabutan perangkat mendadak (`ENODEV`/`EIO`) saat `ReadFile` sinkron atau `OVERLAPPED` aktif** — `EvdevHub` melepaskan slot tanpa panic/spin, `ReadFile` mengembalikan error/0 byte bersih, dan `CancelIo`/`CancelIoEx`/`CloseHandle` membebaskan handle tanpa leak. (Diuji di Task 2 & Task 3)
2. **Isolasi perangkat non-gamepad dan perangkat fisik host pada unit test** — keyboard, mouse, touchpad, tombol power, atau akselerometer wajib ditolak oleh filter kapabilitas `evdev`, dan `EvdevHub::new_for_dir` membuat seluruh unit test `xinput_api`/`evdev_hub` deterministik meski controller fisik sedang tercolok. (Diuji di Task 3)
3. **Anti-double-input tagging & identitas Universal Standard HID Gamepad (Opsi A)** — slot `0..4` wajib memakai VID:PID `0x045E:0x02FF` dan tag `&IG_00`..`&IG_03` pada path HID maupun `DIPROP_GUIDANDPATH`; slot `4..8` wajib memakai `0x1209:0x0001` tanpa `&IG_`. (Diuji di Task 1 & Task 6)
4. **Validasi `dwSize` struct DirectInput & pelepasan lock sebelum callback guest** — `DIDEVICEINSTANCEW` menerima `1100` (penuh) & `1080` (DX3), `DIDEVICEINSTANCEA` menerima `580` (penuh) & `560` (DX3), menolak ukuran lain dengan `DIERR_INVALIDPARAM`; callback `EnumDevices`/`EnumObjects` wajib dapat memanggil balik `IDirectInput8::CreateDevice` atau `GetDeviceInfo` secara re-entrant tanpa deadlock. (Diuji di Task 5)
5. **Preservasi fallback resolver `linux-host` dan perilaku `ReadFile` non-blocking/timeout** — `hid.dll` & `setupapi.dll` di `extra_builtins` tidak boleh mengurangi cakupan simbol Wave 5B (`resolve_hid_symbol`, `resolve_hid_wave5b_symbol`, `resolve_setupapi_symbol`); `ReadFile` sinkron tidak boleh spin 100% CPU saat belum ada event baru dan `FILE_FLAG_OVERLAPPED` wajib mengembalikan `ERROR_IO_PENDING (997)` serta menyelesaikan `OVERLAPPED` lewat `GetOverlappedResult`. (Diuji di Task 2 & Task 6)

---

### Peta Berkas

- **Buat:** `crates/windows-runtime/src/hid_gamepad.rs` — Model kanonik 8-slot, proyeksi XInput/DirectInput/HID, struct ABI + assert, encoder/decoder laporan HID 16B & output rumble 8B, serta `DIPROP_RANGE`/`DIPROP_DEADZONE`.
- **Ubah:** `crates/windows-runtime/src/lib.rs` — Ekspor `pub mod hid_gamepad;`.
- **Buat:** `crates/linux-host/src/hid_hook.rs` — Trait `#![no_std]` `HidDeviceHook`, enum `HidReadOutcome`, rentang handle `0x5400_0000_0000_0001..`, penyimpanan hook global atomic/lock-free.
- **Ubah:** `crates/linux-host/src/lib.rs`, `crates/linux-host/src/image_loader.rs` (`RunnerOptions::hid_device_hook`), `crates/linux-host/src/win64_api.rs` (`CreateFile{A,W}`, `ReadFile`, `WriteFile`, `CloseHandle`), `crates/linux-host/src/kernel32_wave3a_stubs.rs` (`GetOverlappedResult`, `CancelIo`), `crates/linux-host/src/cef_os_wave5b.rs` (`CancelIoEx`).
- **Buat:** `crates/wayland-runner/src/evdev_hub.rs` — `EvdevHub` pull-driven berbasis `inotify_init1`/`inotify_add_watch`, filter `evdev` ketat, pembacaan `EVIOCGID`/`EVIOCGNAME`/`EVIOCGABS`, dukungan `FF_RUMBLE`, `new_for_dir`, dan implementasi `HidDeviceHook` (`poll(evdev_fd)` + `OVERLAPPED` + cancel).
- **Ubah:** `crates/wayland-runner/src/xinput_api.rs` — Proyeksi langsung dari `EvdevHub` slot `0..4`, hapus duplikasi scanner `/dev/input`, isolasi test lewat `EvdevHub::new_for_dir`.
- **Buat:** `crates/wayland-runner/src/dinput8_api.rs` — `DirectInput8Create` + COM vtable penuh `IDirectInput8{A,W}` (11 slot) & `IDirectInputDevice8{A,W}` (32 slot) untuk `GUID_SysMouse`, `GUID_SysKeyboard`, dan slot gamepad `EvdevHub`.
- **Buat:** `crates/wayland-runner/src/hid_api.rs` — Implementasi penuh 19 simbol `hid.dll` + fallback ke `linux_host::media_stubs_wave3b::resolve_hid_symbol` & `linux_host::cef_os_wave5b::resolve_hid_wave5b_symbol`.
- **Buat:** `crates/wayland-runner/src/setupapi_hid_api.rs` — Enumerasi `GUID_DEVINTERFACE_HID` & `DIGCF_ALLCLASSES` + fallback ke `linux_host::dxvk_support_api::resolve_setupapi_symbol`.
- **Ubah:** `crates/wayland-runner/src/input_hub.rs` & `crates/wayland-runner/src/user32_api.rs` — Integrasi perangkat HID aktif dari `EvdevHub` ke `GetRawInputDeviceList`, `GetRawInputDeviceInfoW`, dan pengiriman `WM_INPUT` (`RIM_TYPEHID=2`); ekspos pembacaan delta mouse/keyboard untuk `dinput8_api.rs` serta panggilan `poll` pada `pump_wayland_into_state`.
- **Ubah:** `crates/wayland-runner/src/main.rs` — Registrasi `dinput8.dll`, `hid.dll`, `setupapi.dll` di `extra_builtins` (memakai `BUILTIN_DINPUT8_HANDLE`, `BUILTIN_SETUPAPI_HANDLE`, dan handle sintetis `hid.dll` unik) serta pemasangan `RunnerOptions::hid_device_hook`.

---

### Task 1: Model Kanonik Gamepad, ABI DirectInput 8, & Codec HID `#![no_std]`

**Files:**
- Create: `crates/windows-runtime/src/hid_gamepad.rs`
- Modify: `crates/windows-runtime/src/lib.rs`

**Interfaces:**
- Consumes: `crate::xinput_types::{XInputGamepadLayout, XInputStateLayout, GuideButtonMask}`
- Produces:
  - Konstanta: `MAX_GAMEPAD_SLOTS: usize = 8`, `UNIVERSAL_XINPUT_VID: u16 = 0x045E`, `UNIVERSAL_XINPUT_PID: u16 = 0x02FF`, `UNIVERSAL_GENERIC_VID: u16 = 0x1209`, `UNIVERSAL_GENERIC_PID: u16 = 0x0001`, `HID_INPUT_REPORT_LEN: usize = 16`, `HID_OUTPUT_REPORT_LEN: usize = 8`, `HID_REPORT_ID: u8 = 1`, `HIDP_STATUS_SUCCESS: u32 = 0x0011_0000`, `HIDP_STATUS_INVALID_PREPARSED_DATA: u32 = 0xC011_0001`, `HIDP_STATUS_BUFFER_TOO_SMALL: u32 = 0xC011_0004`, `HIDP_STATUS_USAGE_NOT_FOUND: u32 = 0xC011_0006`, `HIDP_STATUS_DATA_INDEX_NOT_FOUND: u32 = 0xC011_0007`, `GUID_DEVINTERFACE_HID: [u8; 16]`, `DIDEVICEINSTANCEW_SIZE: u32 = 1100`, `DIDEVICEINSTANCEW_DX3_SIZE: u32 = 1080`, `DIDEVICEINSTANCEA_SIZE: u32 = 580`, `DIDEVICEINSTANCEA_DX3_SIZE: u32 = 560`
  - Struct ABI (`#[repr(C)]` + compile-time `size_of`/`offset_of!` asserts):
    - `DiMouseStateLayout` (`16B`), `DiMouseState2Layout` (`20B`), `DiJoyStateLayout` (`80B`), `DiJoyState2Layout` (`272B`), `DiDeviceObjectDataLayout` (`24B` x64), `DiDeviceInstanceWLayout` (`1100B`), `DiDeviceInstanceALayout` (`580B`), `DiDevCapsLayout` (`44B`)
    - `HidAttributesLayout` (`12B`), `HidCapsLayout` (`64B`), `HidButtonCapsLayout` (`72B`), `HidValueCapsLayout` (`72B`), `HidDataLayout` (`8B`), `HidUsageAndPageLayout` (`4B`)
  - Struct & Fungsi:
    - `pub struct CanonicalGamepadState` (field identitas `connected`, `hw_vendor_id`, `hw_product_id`, `hid_vendor_id`, `hid_product_id`, `version`, `name_utf8: [u8; 128]`, `serial_utf8: [u8; 64]`, `generation`, `buttons_mask`, `xinput_buttons`, `guide_pressed`, `lx`, `ly`, `rx`, `ry`, `lt`, `rt`, `pov_hundredths_deg`, `rumble_left`, `rumble_right`)
    - `pub fn assign_universal_hid_ids(slot: usize) -> (u16, u16, Option<u8>)` (slot `0..4` → `(0x045E, 0x02FF, Some(slot as u8))`; `4..8` → `(0x1209, 0x0001, None)`)
    - `pub fn format_hid_device_path(slot: usize, out: &mut [u8; 128]) -> usize` (mengeluarkan `\\?\hid#vid_XXXX&pid_YYYY&ig_0N#slot_N#{4d1e55b2-f16f-11cf-88cb-001111000030}` untuk `0..4`, tanpa `&ig_0N` untuk `4..8`)
    - `pub fn project_xinput_state(state: &CanonicalGamepadState, guide_mask: GuideButtonMask) -> XInputStateLayout`
    - `pub fn project_dinput_joystate(state: &CanonicalGamepadState, range_min: i32, range_max: i32, deadzone_10k: u32) -> DiJoyStateLayout`
    - `pub fn project_dinput_joystate2(state: &CanonicalGamepadState, range_min: i32, range_max: i32, deadzone_10k: u32) -> DiJoyState2Layout`
    - `pub fn encode_hid_input_report(state: &CanonicalGamepadState) -> [u8; 16]`
    - `pub fn decode_hid_output_rumble(report: &[u8]) -> Option<(u16, u16)>`
    - `pub fn canonical_hid_caps() -> HidCapsLayout` (`usage=0x05`, `usage_page=0x01`, `input_report_byte_length=16`, `output_report_byte_length=8`, `number_input_button_caps=1`, `number_input_value_caps=7`, `number_input_data_indices=23`)
    - `pub fn canonical_hid_button_caps() -> HidButtonCapsLayout`
    - `pub fn canonical_hid_value_caps() -> [HidValueCapsLayout; 7]` (X, Y, Z/LT, Rx, Ry, Rz/RT, Hat Switch)
    - `pub fn decode_hid_data(report: &[u8], out: &mut [HidDataLayout]) -> Result<usize, u32>`
    - `pub fn decode_hid_usage_value(report: &[u8], usage_page: u16, usage: u16) -> Result<u32, u32>`
    - `pub fn decode_hid_scaled_usage_value(report: &[u8], usage_page: u16, usage: u16) -> Result<i32, u32>`
    - `pub fn decode_hid_usages_ex(report: &[u8], out: &mut [HidUsageAndPageLayout]) -> Result<usize, u32>`
    - `pub fn validate_dinput_instance_size(dw_size: u32, is_wide: bool) -> bool`

- [ ] **Step 1: Tulis unit test yang gagal (RED) di `crates/windows-runtime/src/hid_gamepad.rs`**

Cakupan test wajib:
- `hid_gamepad_abi_layouts_match_windows_sdk`: verifikasi seluruh ukuran & offset (`DiMouseStateLayout == 16`, `DiMouseState2Layout == 20`, `DiJoyStateLayout == 80`, `DiJoyState2Layout == 272`, `DiDeviceObjectDataLayout == 24`, `DiDeviceInstanceWLayout == 1100`, `DiDeviceInstanceALayout == 580`, `DiDevCapsLayout == 44`, `HidAttributesLayout == 12`, `HidCapsLayout == 64`, `HidButtonCapsLayout == 72`, `HidValueCapsLayout == 72`, `HidDataLayout == 8`).
- `hid_gamepad_universal_ids_and_ig_tagging`: pastikan slot `0` & `3` mendapat `0x045E:0x02FF` dan substring `&ig_00` / `&ig_03`, sedangkan slot `4` mendapat `0x1209:0x0001` tanpa `&ig_`.
- `hid_gamepad_report_roundtrip_and_hidp_decoders`: encode state dengan tombol `0x0005` + `lx = -16384`, `ly = 32767`, `lt = 200`, `rt = 50`, `pov = 9000` ke 16 byte (`report[0] == 1`), lalu verifikasi `decode_hid_data`, `decode_hid_usage_value`, `decode_hid_scaled_usage_value`, `decode_hid_usages_ex`, serta `HIDP_STATUS_BUFFER_TOO_SMALL` saat buffer kurang, dan `decode_hid_output_rumble` untuk laporan 8 byte.
- `hid_gamepad_dinput_range_deadzone_and_dwsize`: uji proyeksi `DIPROP_RANGE` `0..65535` dan `-32768..32767`, deadzone memotong nilai kecil ke titik tengah, dan `validate_dinput_instance_size` menerima `1100`/`1080` (W) dan `580`/`560` (A) serta menolak `100` / `0`.
- `hid_gamepad_xinput_projection_respects_guide_mask`: pastikan `GuideButtonMask::Standard` vs `GuideButtonMask::IncludeGuide` bekerja konsisten.

- [ ] **Step 2: Jalankan test untuk verifikasi RED**

Run: `cargo test -p windows-runtime hid_gamepad`
Expected: FAIL (modul `hid_gamepad` belum ada).

- [ ] **Step 3: Implementasikan `crates/windows-runtime/src/hid_gamepad.rs` dan daftarkan `pub mod hid_gamepad;` di `crates/windows-runtime/src/lib.rs`**

Gunakan tata letak laporan 16-byte deterministik: byte `0` = `HID_REPORT_ID (1)`, byte `1..=2` = 16-bit tombol little-endian, byte `3..=4` = `lx` (`u16` `0..=65535`), byte `5..=6` = `ly`, byte `7..=8` = `rx`, byte `9..=10` = `ry`, byte `11` = `lt`, byte `12` = `rt`, byte `13` = hat (`0..=7` atau `8` = netral), byte `14..=15` = reserved/tombol `16..31` bit tambahan. Output rumble 8-byte: `[1, left_lo, left_hi, right_lo, right_hi, duration_10ms, 0, 0]`. Pastikan seluruh konversi bebas panic, bebas `.unwrap()`/`.expect()`, `#![no_std]`.

- [ ] **Step 4: Verifikasi GREEN & Miri**

Run: `cargo test -p windows-runtime hid_gamepad && cargo +nightly miri test -p windows-runtime hid_gamepad && cargo clippy -p windows-runtime --all-targets -- -D warnings`
Expected: seluruh test PASS, Miri 0 UB, clippy 0 warning.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/hid_gamepad.rs crates/windows-runtime/src/lib.rs
git commit -m "feat(windows-runtime): add #![no_std] canonical gamepad model, DInput8 ABI, and HID codec"
```

---

### Task 2: Seam `#![no_std]` `HidDeviceHook` di `linux-host` (Sync & `OVERLAPPED` I/O)

**Files:**
- Create: `crates/linux-host/src/hid_hook.rs`
- Modify: `crates/linux-host/src/lib.rs`
- Modify: `crates/linux-host/src/image_loader.rs:73-135,595-620`
- Modify: `crates/linux-host/src/win64_api.rs:1238-1320,2393-2420,3118-3245`
- Modify: `crates/linux-host/src/kernel32_wave3a_stubs.rs:310-345,570-590`
- Modify: `crates/linux-host/src/cef_os_wave5b.rs:730-760`

**Interfaces:**
- Consumes: `crate::win64_api::{OverlappedLayout, complete_overlapped_io, complete_overlapped_io_error, set_last_error_code}`
- Produces:
  - `pub const HID_HANDLE_BASE: u64 = 0x5400_0000_0000_0001;`
  - `pub const HID_HANDLE_END: u64 = 0x5400_0000_0000_FFFF;`
  - `pub fn is_hid_handle(handle: u64) -> bool`
  - `pub fn is_hid_device_path_bytes(path_utf8: &[u8]) -> bool` (cek case-insensitive prefix `\\?\hid#`)
  - `pub enum HidReadOutcome { Ready(usize), Pending, Disconnected, Error(u32) }`
  - `pub trait HidDeviceHook: Send + Sync`:
    - `fn open_device(&self, path_utf8: &[u8], overlapped: bool) -> Option<u64>;`
    - `fn read_report(&self, handle: u64, dst: &mut [u8], overlapped: bool) -> HidReadOutcome;`
    - `fn poll_overlapped(&self, handle: u64, wait: bool, dst: &mut [u8]) -> HidReadOutcome;`
    - `fn write_report(&self, handle: u64, src: &[u8]) -> Option<usize>;`
    - `fn cancel_io(&self, handle: u64) -> bool;`
    - `fn close_device(&self, handle: u64) -> bool;`
    - `fn query_device_path(&self, handle: u64, out: &mut [u8; 128]) -> Option<usize>;`
    - `fn query_slot(&self, handle: u64) -> Option<usize>;`
  - `pub fn set_active_hid_hook(hook: Option<&'static dyn HidDeviceHook>)`
  - `pub fn active_hid_hook() -> Option<&'static dyn HidDeviceHook>`
  - Field baru `RunnerOptions::hid_device_hook: Option<&'static dyn crate::hid_hook::HidDeviceHook>` (default `None`).

- [ ] **Step 1: Tulis unit test yang gagal (RED) di `crates/linux-host/src/hid_hook.rs`**

Cakupan test wajib:
- `hid_hook_path_and_handle_detection`: cek `\\?\hid#vid_045e&pid_02ff&ig_00#...`, `\\?\HID#...`, menolak `C:\file.txt`, `\\.\pipe\foo`, dan verifikasi batas `HID_HANDLE_BASE..=HID_HANDLE_END`.
- `hid_hook_routes_overlapped_pending_complete_and_cancel`: gunakan mock `HidDeviceHook` statis; pastikan `CreateFileW` mengembalikan handle HID, `ReadFile` dengan `FILE_FLAG_OVERLAPPED` mengembalikan `0` dengan `ERROR_IO_PENDING (997)`, `GetOverlappedResult(wait=false)` gagal `ERROR_IO_INCOMPLETE (996)` saat masih `Pending`, `GetOverlappedResult(wait=true)` mengisi `bytes_transferred` dan menyelesaikan `OVERLAPPED` saat `Ready(16)`, `CancelIo`/`CancelIoEx` mengembalikan `1`, dan `CloseHandle` mengembalikan `1`.
- `hid_hook_disconnected_read_returns_error_device_not_connected`: saat `HidReadOutcome::Disconnected`, `ReadFile` mengembalikan `0` dengan `ERROR_DEVICE_NOT_CONNECTED (1167)` tanpa panic.

- [ ] **Step 2: Jalankan test untuk verifikasi RED**

Run: `cargo test -p linux-host hid_hook`
Expected: FAIL (modul `hid_hook` belum ada).

- [ ] **Step 3: Implementasikan `hid_hook.rs` dan pasang intersep ringan di `image_loader.rs`, `win64_api.rs`, `kernel32_wave3a_stubs.rs`, `cef_os_wave5b.rs`**

Pastikan hanya 1 cek `is_hid_handle(handle)` / `is_hid_device_path_bytes` pada jalur normal (overhead nol untuk file biasa). Pada `ReadFile` dengan `OVERLAPPED`, catat `(handle, ov_ptr, buf_ptr, buf_len)` di tabel pending kecil di `hid_hook.rs` (kapasitas 64, dilindungi `FutexLock`, nol heap bila tidak perlu) agar `GetOverlappedResult` dan `CancelIo`/`CancelIoEx` tahu buffer tujuan dan dapat memanggil `complete_overlapped_io` / `complete_overlapped_io_error` dengan benar.

- [ ] **Step 4: Verifikasi GREEN**

Run: `cargo test -p linux-host hid_hook`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/hid_hook.rs crates/linux-host/src/lib.rs crates/linux-host/src/image_loader.rs crates/linux-host/src/win64_api.rs crates/linux-host/src/kernel32_wave3a_stubs.rs crates/linux-host/src/cef_os_wave5b.rs
git commit -m "feat(linux-host): add #![no_std] HidDeviceHook seam with sync and OVERLAPPED I/O routing"
```

---

### Task 3: Backend Pull-Driven `inotify` + `evdev` (`EvdevHub`) & Integrasi `xinput_api.rs`

**Files:**
- Create: `crates/wayland-runner/src/evdev_hub.rs`
- Modify: `crates/wayland-runner/src/xinput_api.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `windows_runtime::hid_gamepad::*`, `linux_host::hid_hook::{HidDeviceHook, HidReadOutcome, HID_HANDLE_BASE, HID_HANDLE_END}`, `linux_host::syscall::{PollFdLayout, sys_poll}`
- Produces:
  - `pub struct EvdevHub`
  - `pub fn global_evdev_hub() -> &'static Mutex<EvdevHub>`
  - `impl EvdevHub`:
    - `pub fn new_default() -> Self` (memantau `/dev/input` via `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` + `inotify_add_watch` `IN_CREATE | IN_DELETE | IN_ATTRIB`)
    - `pub fn new_for_dir(dir: &Path) -> Self` (untuk isolasi unit test dari controller fisik host!)
    - `pub fn poll_all(&mut self)` (pull-driven: cek event `inotify`, rescan hanya bila ada perubahan, drain non-blocking semua fd `evdev` aktif, disconnect slot pada `ENODEV`/`EIO`)
    - `pub fn snapshot_slot(&mut self, slot: usize) -> Option<CanonicalGamepadState>`
    - `pub fn active_slots(&mut self) -> Vec<(usize, CanonicalGamepadState)>`
    - `pub fn set_rumble(&mut self, slot: usize, left: u16, right: u16) -> Result<(), u32>`
    - `pub fn drain_hid_events(&mut self) -> Vec<(usize, [u8; 16])>` (snapshot perubahan `generation` terbaru untuk `WM_INPUT` `RIM_TYPEHID`)
  - `pub static EVDEV_HID_HOOK: EvdevHidHook;` (implementasi `HidDeviceHook` dengan `poll(evdev_fd, ...)` timeout pendek 50 ms berulang agar `CancelIo`/`CloseHandle` & unplug langsung memutus `ReadFile` sinkron tanpa 100% CPU spin)

- [ ] **Step 1: Tulis unit test yang gagal (RED) di `crates/wayland-runner/src/evdev_hub.rs` & perbarui isolasi test di `xinput_api.rs`**

Cakupan test wajib:
- `evdev_hub_isolated_dir_ignores_host_controllers`: `EvdevHub::new_for_dir(temp_dir_kosong)` mengembalikan `active_slots().is_empty()` meskipun host memiliki gamepad fisik tercolok.
- `evdev_hub_classify_rejects_keyboard_mouse_and_accepts_gamepad`: uji fungsi murni `is_gamepad_capabilities(ev_bits, key_bits, abs_bits)` menolak keyboard (tanpa `EV_ABS`), mouse (tanpa `BTN_SOUTH`/`BTN_TRIGGER`), power button, serta menerima gamepad (`BTN_SOUTH` + `ABS_X`/`ABS_Y`) dan joystick generik (`BTN_TRIGGER` + `ABS_X`/`ABS_Y`).
- `evdev_hub_disconnect_on_enodev_and_eio_clears_slot`: pastikan error `ENODEV (19)` dan `EIO (5)` mencabut slot & menandai handle HID terkait terputus (`HidReadOutcome::Disconnected`), sementara `EAGAIN (11)` mempertahankan slot.
- `evdev_hub_inotify_hotplug_detects_new_file_without_polling_scan`: buat direktori sementara, pasang `EvdevHub::new_for_dir`, pastikan sebelum file berubah `inotify_pending` bernilai `false`, lalu setelah membuat file kosong di direktori tersebut `drain_inotify()` mengembalikan `true`.
- `evdev_hid_hook_open_read_write_cancel_close_lifecycle`: uji `open_device` path valid/invalid, `close_device`, `cancel_io`, dan `read_report` pada handle tidak valid.
- Perbarui `xinput_api::tests::xinput_returns_not_connected_safely_for_invalid_user_and_missing_devices` agar memakai `EvdevHub::new_for_dir(Path::new("/nonexistent/dev/input/dir"))` sehingga selalu PASS meski ada controller fisik di host.

- [ ] **Step 2: Jalankan test untuk verifikasi RED**

Run: `cargo test -p wayland-runner evdev_hub`
Expected: FAIL (modul `evdev_hub` belum ada).

- [ ] **Step 3: Implementasikan `evdev_hub.rs` dan hubungkan `xinput_api.rs` ke `global_evdev_hub()`**

Gunakan `extern "C"` glibc untuk `inotify_init1`, `inotify_add_watch`, dan `ioctl` (`EVIOCGID = 0x8008_4502`, `EVIOCGNAME(128) = 0x8080_4506`, `EVIOCGBIT_*`, `EVIOCGABS_*`, `EVIOCSFF`, `EVIOCRMFF`). Simpan `hw_vendor_id`/`hw_product_id` untuk normalisasi internal dan selalu ekspos `hid_vendor_id`/`hid_product_id` hasil `assign_universal_hid_ids(slot)`. Pastikan `xinput_api.rs` tidak lagi memiliki duplikasi scanner `/dev/input` dan seluruh struct `InputEventLayout`/`InputAbsInfoLayout`/`FfEffectLayout` tetap terverifikasi `size_of`/`offset_of!`.

- [ ] **Step 4: Verifikasi GREEN**

Run: `cargo test -p wayland-runner -- --test-threads=1 evdev_hub xinput_api`
Expected: seluruh test `evdev_hub` dan `xinput_api` PASS (bebas bocor perangkat host).

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/evdev_hub.rs crates/wayland-runner/src/xinput_api.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): add pull-driven inotify+evdev hub and project XInput from it"
```

---

### Task 4: Integrasi RawInput HID di `InputHub` & `user32_api.rs` + Akses Delta untuk DirectInput

**Files:**
- Modify: `crates/wayland-runner/src/input_hub.rs`
- Modify: `crates/wayland-runner/src/user32_api.rs`

**Interfaces:**
- Consumes: `crate::evdev_hub::global_evdev_hub`, `windows_runtime::hid_gamepad::{CanonicalGamepadState, format_hid_device_path, HID_INPUT_REPORT_LEN}`
- Produces:
  - `pub const RAW_DEVICE_HID_HANDLE_BASE: u64 = 0x100;`
  - `pub struct DirectInputSnapshot { pub mouse_dx: i32, pub mouse_dy: i32, pub mouse_wheel: i32, pub mouse_buttons: [u8; 8], pub dik_keys: [u8; 256] }`
  - `pub fn snapshot_dinput_mouse_keyboard() -> DirectInputSnapshot` (dipanggil oleh `dinput8_api.rs` tanpa menahan lock `EVDEV_HUB`)
  - `pub fn set_directinput_mouse_exclusive(active: bool)` (meneruskan `DirectInputExclusive` ke `PointerModeMachine` + sync Wayland constraint)
  - `InputHub::enumerate_raw_devices` & `InputHub::get_raw_device_info_w` mendukung perangkat HID aktif (`hDevice = 0x100 + slot`, `RIM_TYPEHID = 2`, `RIDI_DEVICENAME`, `RIDI_DEVICEINFO`, `RIDI_PREPARSEDDATA`).
  - `pump_wayland_into_state` memanggil `global_evdev_hub().poll_all()` dan menerbitkan `WM_INPUT` (`RIM_TYPEHID = 2`, `48B`) hanya ketika `hid_reg.is_registered()`.

- [ ] **Step 1: Tulis unit test yang gagal (RED) di `crates/wayland-runner/src/input_hub.rs`**

Cakupan test wajib:
- `input_hub_enumerates_hid_gamepads_with_ig_tag_and_device_info`: berikan slice 2 `CanonicalGamepadState` sintetis (slot 0 dan slot 4), pastikan `enumerate_raw_devices` mengembalikan 4 entri (Mouse, Keyboard, HID slot 0, HID slot 4), `RIDI_DEVICENAME` slot 0 mengandung `&ig_00` dan slot 4 tidak, `RIDI_DEVICEINFO` mengisi `dwType = 2`, `dwVendorId = 0x045E`/`0x1209`, `usUsagePage = 1`, `usUsage = 5`, dan `RIDI_PREPARSEDDATA` mengembalikan buffer non-nol valid.
- `input_hub_dinput_snapshot_tracks_mouse_delta_and_dik_keys`: pastikan akumulasi `mouse_dx`/`mouse_dy`/`mouse_wheel` ter-reset setelah snapshot dibaca (consume delta) dan tombol keyboard terpetakan ke scancode DIK (`DIK_W = 0x11`, `DIK_A = 0x1E`, `DIK_S = 0x1F`, `DIK_D = 0x20`).

- [ ] **Step 2: Jalankan test untuk verifikasi RED**

Run: `cargo test -p wayland-runner input_hub`
Expected: FAIL (simbol/perilaku HID baru belum ada).

- [ ] **Step 3: Implementasikan ekstensi `input_hub.rs` & hook ringan di `user32_api.rs`**

Patuhi ketat urutan lock §5.1 (`USER32_STATE` -> `GDI_BITMAP_TABLE` -> `EVDEV_HUB`). Kumpulkan daftar snapshot gamepad dari `global_evdev_hub()` dengan `poll_all()` hanya pada saat tidak melanggar urutan lock, lalu dorong `RawInputPacket::Hid` ke `InputHub`. Pastikan `set_directinput_mouse_exclusive` juga memicu `sync_pointer_constraint_to_wayland`.

- [ ] **Step 4: Verifikasi GREEN**

Run: `cargo test -p wayland-runner -- --test-threads=1 input_hub user32_api::tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/input_hub.rs crates/wayland-runner/src/user32_api.rs
git commit -m "feat(wayland-runner): expose evdev HID devices via RawInput and DirectInput snapshots"
```

---

### Task 5: Builtin Penuh `dinput8.dll` (`IDirectInput8{A,W}` & `IDirectInputDevice8{A,W}`)

**Files:**
- Create: `crates/wayland-runner/src/dinput8_api.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `linux_host::os_wave5a::BUILTIN_DINPUT8_HANDLE`, `windows_runtime::hid_gamepad::*`, `crate::evdev_hub::global_evdev_hub`, `crate::user32_api::{snapshot_dinput_mouse_keyboard, set_directinput_mouse_exclusive}`
- Produces:
  - `pub fn resolve_dinput8_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>`
  - `DirectInput8Create(hinst, version, riid, ppv_out, punk_outer) -> u32` mendukung `IID_IDirectInput8W` (`BF798031-483A-4DA2-AA99-5D64ED369700`) dan `IID_IDirectInput8A` (`BF798030-483A-4DA2-AA99-5D64ED369700`)
  - Vtable COM `IDirectInput8{A,W}` (11 slot): `QueryInterface`, `AddRef`, `Release`, `CreateDevice`, `EnumDevices`, `GetDeviceStatus`, `RunControlPanel`, `Initialize`, `FindDevice`, `EnumDevicesBySemantics`, `ConfigureDevices`
  - Vtable COM `IDirectInputDevice8{A,W}` (32 slot sesuai `dinput.h`): termasuk `GetCapabilities`, `EnumObjects`, `GetProperty` (`DIPROP_RANGE`, `DIPROP_DEADZONE`, `DIPROP_GUIDANDPATH` dengan tag `&IG_0N` untuk slot `0..4`, `DIPROP_VIDPID`), `SetProperty`, `Acquire`, `Unacquire`, `GetDeviceState` (`DIMOUSESTATE`, `DIMOUSESTATE2`, `[u8; 256]`, `DIJOYSTATE`, `DIJOYSTATE2`), `GetDeviceData`, `SetDataFormat`, `SetCooperativeLevel` (`DISCL_EXCLUSIVE` pada `GUID_SysMouse` memanggil `set_directinput_mouse_exclusive(true)`), `GetObjectInfo`, `GetDeviceInfo` (validasi `dwSize`), `Poll`, serta `DIERR_UNSUPPORTED` untuk method action-map langka.

- [ ] **Step 1: Tulis unit test yang gagal (RED) di `crates/wayland-runner/src/dinput8_api.rs`**

Cakupan test wajib:
- `dinput8_create_validates_iid_and_refcount`: menolak `IID` acak dengan `E_NOINTERFACE`, menerima `IID_IDirectInput8W` & `IID_IDirectInput8A`, `AddRef`/`Release` siklus hidup bersih.
- `dinput8_sysmouse_exclusive_and_syskeyboard_state`: `CreateDevice(GUID_SysMouse)` -> `SetCooperativeLevel(hwnd, DISCL_EXCLUSIVE | DISCL_FOREGROUND)` -> `Acquire` -> `GetDeviceState(16)` & `(20)` -> `Unacquire` (verifikasi flag exclusive dilepas). `GUID_SysKeyboard` -> `GetDeviceState(256)` valid.
- `dinput8_enum_devices_releases_lock_before_callback`: callback `EnumDevices` secara re-entrant memanggil `IDirectInput8::CreateDevice` & `GetDeviceStatus` di dalamnya tanpa deadlock, dan `GetDeviceInfo` menerima `dwSize = 1100`/`1080` (W) dan `580`/`560` (A) serta menolak `dwSize = 32` dengan `DIERR_INVALIDPARAM`.
- `dinput8_gamepad_diprop_range_deadzone_and_guidandpath`: verifikasi `SetProperty(DIPROP_RANGE)` `-32768..32767` & `DIPROP_DEADZONE`, `GetProperty(DIPROP_GUIDANDPATH)` memuat `&ig_00` untuk slot `0`, serta `GetDeviceState(80)`/`(272)`.

- [ ] **Step 2: Jalankan test untuk verifikasi RED**

Run: `cargo test -p wayland-runner dinput8_api`
Expected: FAIL (modul `dinput8_api` belum ada).

- [ ] **Step 3: Implementasikan `dinput8_api.rs` dan daftarkan di `main.rs::extras` dengan `BUILTIN_DINPUT8_HANDLE`**

Simpan daftar perangkat saat `EnumDevices` ke `Vec` lokal terlebih dahulu lalu lepaskan semua lock sebelum memanggil fungsi callback guest (`extern "win64" fn`). Pada `Drop`/`Release` terakhir device mouse eksklusif, pastikan `set_directinput_mouse_exclusive(false)` selalu dipanggil agar kursor tidak pernah macet terkunci.

- [ ] **Step 4: Verifikasi GREEN**

Run: `cargo test -p wayland-runner -- --test-threads=1 dinput8_api`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/dinput8_api.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): implement full DirectInput 8 COM vtables for mouse, keyboard, and gamepads"
```

---

### Task 6: Builtin `hid.dll` (19 Simbol), `setupapi.dll` (Enumerasi HID), & Registrasi `main.rs`

**Files:**
- Create: `crates/wayland-runner/src/hid_api.rs`
- Create: `crates/wayland-runner/src/setupapi_hid_api.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `windows_runtime::hid_gamepad::*`, `linux_host::hid_hook::{active_hid_hook, set_active_hid_hook}`, `linux_host::media_stubs_wave3b::{BUILTIN_HID_HANDLE (atau konstanta unik jika belum pub), resolve_hid_symbol}`, `linux_host::cef_os_wave5b::resolve_hid_wave5b_symbol`, `linux_host::dxvk_support_api::{BUILTIN_SETUPAPI_HANDLE, resolve_setupapi_symbol}`, `crate::evdev_hub::{global_evdev_hub, EVDEV_HID_HOOK}`
- Produces:
  - `hid_api::resolve_hid_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>` mengimplementasikan seluruh 19 simbol: `HidD_GetHidGuid`, `HidD_GetAttributes`, `HidD_GetManufacturerString`, `HidD_GetProductString`, `HidD_GetSerialNumberString`, `HidD_GetPreparsedData`, `HidD_FreePreparsedData`, `HidP_GetCaps`, `HidP_GetButtonCaps`, `HidP_GetValueCaps`, `HidP_GetData`, `HidP_GetUsageValue`, `HidP_GetScaledUsageValue`, `HidP_GetUsagesEx`, `HidP_MaxDataListLength`, `HidP_SetUsages`, `HidP_SetUsageValue`, `HidD_SetOutputReport`, `HidD_GetFeature` — dengan fallback ke resolver `linux-host` untuk simbol tak dikenal.
  - `setupapi_hid_api::resolve_setupapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>` mengimplementasikan `SetupDiGetClassDevs{A,W}`, `SetupDiEnumDeviceInterfaces`, `SetupDiGetDeviceInterfaceDetailW`, `SetupDiEnumDeviceInfo`, `SetupDiGetDeviceInstanceId{A,W}`, `SetupDiGetDeviceRegistryProperty{A,W}`, `SetupDiDestroyDeviceInfoList` untuk `GUID_DEVINTERFACE_HID` & `DIGCF_ALLCLASSES` — dengan fallback ke `linux_host::dxvk_support_api::resolve_setupapi_symbol`.
  - `main.rs` mendaftarkan `hid.dll`, `setupapi.dll`, dan `dinput8.dll` di `extras` serta mengisi `RunnerOptions::hid_device_hook: Some(&evdev_hub::EVDEV_HID_HOOK)`.

- [ ] **Step 1: Tulis unit test yang gagal (RED) di `hid_api.rs` dan `setupapi_hid_api.rs`**

Cakupan test wajib:
- `hid_api_resolves_all_19_symbols_and_decodes_preparsed_report`: pastikan seluruh 19 simbol me-resolve ke alamat non-nol, `HidD_GetHidGuid` mengembalikan `GUID_DEVINTERFACE_HID`, `HidD_GetAttributes` mengisi `12B` (`0x045E:0x02FF` untuk slot 0), `HidD_GetPreparsedData` -> `HidP_GetCaps` -> `HidP_GetButtonCaps` -> `HidP_GetValueCaps` -> `HidP_MaxDataListLength` (`23`) -> `HidP_GetData` -> `HidP_GetUsageValue` -> `HidP_GetScaledUsageValue` -> `HidP_GetUsagesEx` -> `HidD_FreePreparsedData`.
- `hid_api_output_report_and_fallback_safety`: `HidD_SetOutputReport` mem-parse buffer 8 byte tanpa panic dan menolak buffer `< 8` byte / pointer null; `HidP_GetCaps` dengan preparsed data tidak valid mengembalikan `HIDP_STATUS_INVALID_PREPARSED_DATA`.
- `setupapi_hid_enumerates_interfaces_with_ig_tag_and_falls_back_cleanly`: uji `SetupDiGetClassDevsW(&GUID_DEVINTERFACE_HID, ...)` -> `SetupDiEnumDeviceInterfaces` -> `SetupDiGetDeviceInterfaceDetailW` (2-tahap: query ukuran dulu lalu isi path berisi `&ig_00` untuk slot 0 dan tanpa `&ig_` untuk slot 4) -> `SetupDiEnumDeviceInfo` -> `SetupDiGetDeviceInstanceId{A,W}` -> `SetupDiGetDeviceRegistryProperty{A,W}` -> `SetupDiDestroyDeviceInfoList`; pastikan GUID non-HID mengembalikan `INVALID_HANDLE_VALUE` lewat fallback `dxvk_support_api`.

- [ ] **Step 2: Jalankan test untuk verifikasi RED**

Run: `cargo test -p wayland-runner hid_api setupapi_hid_api`
Expected: FAIL (modul belum ada).

- [ ] **Step 3: Implementasikan `hid_api.rs`, `setupapi_hid_api.rs`, dan sambungkan `main.rs` (`extra_builtins` + `hid_device_hook`)**

Pastikan `HidD_GetPreparsedData` mengembalikan token preparsed unik (`0x5044_0000_0000_0001 + slot`) atau alokasi metadata kecil terkelola, sehingga `HidP_*` dapat memvalidasi preparsed data dan mengetahui slot/identitas Universal Standard HID tanpa membocorkan pointer raw. Verifikasi konstanta handle `hid.dll` tidak bertabrakan dengan daftar `BUILTIN_*_HANDLE` yang sudah ada.

- [ ] **Step 4: Verifikasi GREEN seluruh suite Wave 3**

Run:
```bash
cargo test -p portable-executable -p windows-runtime -p linux-host
cargo test -p wayland-runner -- --test-threads=1
cargo +nightly miri test -p portable-executable -p windows-runtime
cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings
RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release -p wayland-runner
```
Expected: semua test PASS (termasuk `xinput_api` tanpa bergantung controller fisik host), Miri 0 UB, clippy `wayland-runner` 0 warning, build release sukses.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/hid_api.rs crates/wayland-runner/src/setupapi_hid_api.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): implement 19-symbol hid.dll, setupapi HID enumeration, and wire Input Fabric"
```

---

### Task 7: Review Akhir `pro`, Verifikasi Live Wave 3, & Penutupan Milestone 5

- [ ] **Step 1: Audit statis `AGENTS.md` §1–§9 & tidak ada kata terlarang di diff**

Run cek header baris 1, nol `#[allow(`/`#![allow(`, nol `.unwrap()`/`.expect()` di 4 crate inti, nol `std`/`libc` di 4 crate inti, dan nol nama merek lapisan kompatibilitas eksternal di `docs/` & komentar kode baru.

- [ ] **Step 2: Review independen model `pro` atas seluruh diff Wave 3**

Perbaiki seluruh temuan `Critical`/`Important` via TDD sebelum verifikasi live akhir.

- [ ] **Step 3: Verifikasi live end-to-end (`StarRail.exe` di Wayland)**

Uji deteksi gamepad (bila controller fisik tercolok) / stabilitas zero-crash dengan Mouse+Keyboard + kursor kustom 32×32 + drag + scroll tetap utuh, nol regresi `<RI> Failed to get input data`, nol kebocoran FD `/dev/input`, dan nol proses zombie saat keluar.

- [ ] **Step 4: Gerbang penutupan workspace (setelah Wave 3 selesai)**

Selesaikan backlog pre-existing workspace (10 lint `clippy` di `linux-host`, stabilisasi test flaky `ws2_32_select_reports_wsaenotsock_for_closed_fd` bila masih muncul), lalu jalankan segar:
- `cargo build --release --workspace`
- `cargo test --workspace -- --test-threads=1` (atau paralel penuh setelah isolasi state global)
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo +nightly miri test -p portable-executable -p windows-runtime`
- `readelf -d target/release/win64-runner` (100% statis)
