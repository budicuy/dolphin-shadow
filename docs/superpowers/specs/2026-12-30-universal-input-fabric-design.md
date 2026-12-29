# Desain Arsitektur: Zero-IPC Unified Input Fabric

**Tanggal:** 2026-12-30  
**Status:** Disetujui (Telah Melewati Builder Check)  
**Cakupan Workspace:** `crates/windows-runtime`, `crates/linux-host`, `crates/wayland-runner`

---

## 1. Pernyataan Orisinalitas & Clean-Room

Seluruh arsitektur **Zero-IPC Unified Input Fabric** ini dirancang ulang dari nol dan dibangun 100% murni secara *clean-room* di Rust menggunakan spesifikasi publik antarmuka Win32/DirectInput/HID, spesifikasi XML resmi protokol Wayland (`/usr/share/wayland*`), dan UAPI kernel Linux (`linux/input.h`, `sys/inotify.h`, `memfd_create`). **Tidak ada satupun komponen, kode sumber, skema server broker, driver bus virtual, atau tambalan dari lapisan kompatibilitas eksternal mana pun** di dalam rancangan maupun implementasinya.

---

## 2. Latar Belakang, Tujuan, & Masalah yang Diselesaikan

### 2.1 Masalah Saat Ini
Lapisan input `wayland-runner` saat ini tumbuh secara bertahap di dalam [user32_api.rs](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/crates/wayland-runner/src/user32_api.rs) (~6.600 baris) dan [wayland_client.rs](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/crates/wayland-runner/src/wayland_client.rs) dengan 5 celah arsitektural yang menghambat kompatibilitas lintas game & lintas distro Linux:

1. **Pencampuran mode `Confined` vs `Locked` pada `ClipCursor`:**
   - Inspeksi biner game Unity (`UnityPlayer.dll` `0x1806939a7` & `0x180693ee0`) membuktikan bahwa game Windows memanggil `ClipCursor(&rect)` dalam dua semantik yang bertolak belakang:
     - `rect` titik (`width <= 1 && height <= 1`, mis. `0×0` di titik tengah) untuk kamera 3D (`Locked`).
     - `rect` area jendela penuh (mis. `1920×1080`) untuk membatasi kursor tetap di dalam jendela sambil tetap bebas bergerak/drag (`Confined`).
   - Implementasi lama langsung memanggil `zwp_pointer_constraints_v1.lock_pointer` untuk **semua** `ClipCursor` non-null, sehingga mode `Confined` ikut membekukan `wl_pointer.motion` (`WM_MOUSEMOVE`) dan mematikan interaksi klik-tahan-drag (seperti menyeret kartu di UI papan/strategi).
2. **Belum ada batching `wl_pointer.frame` & protokol scroll v8 (`axis_value120`):**
   - Event `motion`, `button`, dan `axis` dikirim terpisah tanpa menghormati batas atomik `wl_pointer.frame` (Wayland v5+), serta belum mengonsumsi `axis_value120` (v8) atau `axis_discrete` (v5) sehingga konsistensi gulir antar compositor (KWin, GNOME Mutter, Sway/wlroots, Hyprland, COSMIC) tidak seragam.
3. **Kursor kustom bawaan game belum dirender ke Wayland:**
   - `gdi32!CreateDIBSection` dan `gdi32!CreateBitmap` masih berupa stub yang mengembalikan `0`, sehingga `user32!CreateIconIndirect` tidak menerima data piksel kursor kustom game dan tidak ada rendering `wl_shm` cursor surface.
4. **Cakupan API perangkat input belum menyatu:**
   - `dinput8.dll` (`DirectInput8Create`), `hid.dll` (`HidD_*`/`HidP_*`), `setupapi.dll` (enumerasi interface HID), serta `user32!GetRawInputDeviceList`/`GetRawInputDeviceInfoW` belum terhubung ke perangkat input nyata. Game yang memakai DirectInput 8 (game PC klasik, engine Jepang, kontroler non-Xbox) atau HID/RawInput (DualSense/DualShock/Switch/InControl) tidak melihat perangkat.
5. **Polling gamepad & ketergantungan host pada test:**
   - [xinput_api.rs](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/crates/wayland-runner/src/xinput_api.rs) hanya melayani XInput lewat polling periodik `/dev/input/event*` dan test unitnya sempat gagal saat controller fisik sedang tercolok di host.

### 2.2 Goals
1. **Satu sumber kebenaran in-process (Zero-IPC):** seluruh event Wayland dan `evdev` masuk ke 1 mesin state kanonik `InputFabric` tanpa hop proses broker dan tanpa driver bus palsu.
2. **Kompatibilitas lintas engine game Windows:** Unity (Legacy InputManager, New Input System, InControl), Unreal Engine, DirectInput 8 (Mouse/Keyboard/Gamepad), RawInput (Mouse/Keyboard/HID), XInput, dan UI klik-tahan-drag / RTS / MOBA / FPS *pointer-warp*.
3. **Kompatibilitas lintas distro & compositor Linux Wayland:** KDE KWin, GNOME Mutter, Sway/wlroots, Hyprland, COSMIC di Arch, Fedora, Ubuntu, Debian, NixOS, SteamOS — hanya bergantung pada `libwayland-client.so.0`, `libxkbcommon.so.0`, dan kernel Linux (`/dev/input/event*`, `inotify`, `memfd_create`).
4. **Kursor bawaan game tampil asli & hemat CPU:** render `CreateDIBSection` + `CreateIconIndirect` -> `wl_shm` `ARGB8888` dengan *content-hash LRU cache* O(1).
5. **Siap mouse polling rate tinggi (1000Hz–8000Hz):** *lossless dual-channel coalescing* agar antrean `WM_MOUSEMOVE` tidak pernah macet tanpa kehilangan akurasi aim RawInput/DirectInput.
6. **Bug klik-tahan-drag tuntas terverifikasi live** di sesi game tanpa regresi pada kamera 3D, scroll wheel, keyboard XKB, maupun clipboard.

### 2.3 Non-Goals & Anti-Goals
- **Non-Goals:**
  - Tidak mendukung X11 / XWayland (Wayland-only sesuai `AGENTS.md`).
  - Tidak menambah dependency crate pihak ketiga baru pada 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) maupun pustaka runtime distro seperti `libSDL2.so`/`libSDL3.so`/`libudev.so`.
  - Tidak membuka `/dev/hidraw*` mentah (sering terkunci izin `root` tanpa aturan `udev` khusus di banyak distro).
  - Tidak mendukung stylus tablet (`zwp_tablet_v2`), multi-touch layar sentuh (`wl_touch`), atau force-feedback lanjutan di luar `FF_RUMBLE` (periodic/spring/damper) pada iterasi ini.
- **Anti-Goals (kegagalan meski secara teknis terkompilasi):**
  - Melakukan hardcode nama game, nama kelas jendela game tertentu, atau VID/PID khusus satu judul game.
  - Membiarkan [user32_api.rs](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/crates/wayland-runner/src/user32_api.rs) makin membengkak — logika input harus dipecah ke modul terpisah yang bersih.
  - Menahan mutex `InputHub` saat memanggil `WndProc` guest atau syscall blocking Wayland (berisiko deadlock re-entrant).
  - Memasukkan `std`, `libc`, `#[allow(...)]`, atau `.unwrap()`/`.expect()` di 4 crate inti `#![no_std]`.

---

## 3. Batasan Arsitektural (`AGENTS.md` §1–§9)

1. **4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]`**, tanpa `std`, tanpa `libc`, tanpa crate eksternal baru, dan **seluruh modul baru di `windows-runtime` wajib lulus `cargo +nightly miri test`**.
2. **Hanya `wayland-runner`** yang memakai `std`, `dlopen` (`libwayland-client.so.0`, `libxkbcommon.so.0`), dan syscall host Linux (`inotify`, `evdev`, `memfd_create`).
3. **Disiplin ABI & Kode:** seluruh struct ABI Windows & Wayland wajib `#[repr(C)]` fixed-width dengan `const _: () = assert!(size_of::<...>() == ...)` dan `offset_of!`; `dead_code = "deny"`; nol `#[allow(...)]`/`#![allow(...)]`; dokumentasi kernel-doc + `// SAFETY:`; header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`.
4. **Prioritas registrasi builtin (`image_loader.rs`):** `RunnerOptions::extra_builtins` didaftarkan terakhir dan menimpa resolver bawaan `linux-host`. Dengan demikian `wayland-runner` dapat menyediakan implementasi penuh `dinput8.dll`, `hid.dll`, dan `setupapi.dll` (dengan fallback ke resolver `linux-host` untuk kelas perangkat non-HID pada `setupapi.dll`).

---

## 4. Perbandingan Pendekatan & Keputusan Arsitektur

| Pendekatan | Mekanisme | Trade-off | Keputusan |
|---|---|---|---|
| **1. Zero-IPC Unified Input Fabric (`windows-runtime` `#![no_std]` + `wayland-runner` Hub)** | Satu state machine kanonik in-process (Miri-verified) + proyeksi stateless ke `user32`/RawInput, `xinput`, `dinput8`, `hid`/`setupapi`, ditambah `wl_shm` cursor cache & `inotify`+`evdev`. | Perlu menulis & memelihara vtable COM `dinput8`, sintesis laporan HID, dan pool `wl_shm` sendiri secara TDD per gelombang. | **DIPILIH** — latensi terendah (nol hop broker IPC), 100% clean-room, portabel di semua distro tanpa `libSDL3`/`hidraw` root, dan terverifikasi Miri. |
| **2. Delegasi ke `libSDL3.so` / `libSDL2.so` via `dlopen`** | Menyerahkan window/input/gamepad ke pustaka SDL host lalu menerjemahkan `SDL_Event` ke Win32. | Bentrok dengan koneksi `WaylandConnection` + `vkCreateWaylandSurfaceKHR` + fractional scaling 1:1 yang sudah stabil; bergantung pada keberadaan paket `libSDL3` di distro pengguna. | Ditolak. |
| **3. Patch per-API terpisah + `/dev/hidraw*` passthrough** | Menambal `confine_pointer` + `wl_shm` langsung di `user32_api.rs`, lalu mengakses `/dev/hidraw*` untuk HID. | `/dev/hidraw*` diblokir izin `root` pada banyak distro tanpa aturan `udev` khusus; memperparah kompleksitas `user32_api.rs` yang sudah terlalu besar. | Ditolak. |

---

## 5. Arsitektur Zero-IPC Unified Input Fabric

```
  [Wayland Compositor]                      [Linux Kernel]
  wl_pointer (v1..v8)                       /dev/input (inotify)
  wl_keyboard + XKB                         /dev/input/event* (evdev + FF_RUMBLE)
  zwp_pointer_constraints_v1 (lock+confine)
  zwp_relative_pointer_v1
  wp_cursor_shape_v1 + wl_shm
           │                                         │
           ▼                                         ▼
  ┌──────────────────────────────────────────────────────────┐
  │            wayland-runner :: InputHub (In-Process)       │
  │  ┌────────────────────────────────────────────────────┐  │
  │  │  windows-runtime (#![no_std], Miri-verified Core)  │  │
  │  │  • PointerModeMachine (Free / Confined / Locked)   │  │
  │  │  • DualChannelCoalescer (WM_MOUSEMOVE + RawDelta)  │  │
  │  │  • CursorBitmapConverter (DIB -> Premul ARGB8888)  │  │
  │  │  • CanonicalGamepadModel (evdev -> XInput/DI/HID)  │  │
  │  └────────────────────────────────────────────────────┘  │
  │  • AtomicKeyBitmap ([AtomicU8; 256] lock-free hot path)  │
  │  • Non-Destructive HRAWINPUT Ring (2048) + Buffer Queue  │
  │  • Cached wl_shm Cursor Pool (16-slot FNV-1a LRU)        │
  └──────┬────────────────┬────────────────┬─────────────────┘
         │                │                │
         ▼                ▼                ▼
   user32.dll        dinput8.dll       xinput1_4 / 1_3 / 9_1_0
   gdi32.dll         (Mouse/Kbd/Pad    hid.dll + setupapi.dll
   (WM_*, RawInput,   COM vtables)     + linux-host HidDeviceHook
    Cursor, Capture)                   (CreateFileW/ReadFile/WriteFile)
```

### 5.1 Disiplin Concurrency & Lock Ordering (Wajib Dipatuhi di Semua Wave)
1. **Atomic Key/Button Hot Path:** Status tombol keyboard & mouse (`VK_LBUTTON=0x01..0xFF`) dicerminkan ke `AtomicU8[256]` (bit 7 = *currently down*, bit 0 = *toggled/pressed-since-last*). `GetAsyncKeyState` dan `GetKeyState` membaca langsung secara atomic **tanpa mengambil mutex**.
2. **Urutan Lock Ketat (Anti-Deadlock):** Jika lebih dari satu lock dibutuhkan, urutan wajib adalah `USER32_STATE` -> `GDI_BITMAP_TABLE` -> `EVDEV_HUB` (tidak pernah sebaliknya).
3. **Nol Lock saat Callback Guest:** Mutex **wajib dilepas** sebelum memanggil `WndProc` guest (`DispatchMessage*`/`SendMessage*`), callback `EnumDevices`/`EnumObjects` DirectInput, maupun operasi blocking.

---

## 6. Spesifikasi Per Gelombang (3 Wave Implementasi)

### Wave 1: Fondasi Input Fabric, Pointer FSM (`Free`/`Confined`/`Locked`), Scroll v8, Coalescing, & Tuntas Bug Drag

#### 6.1.1 Core `#![no_std]` di `crates/windows-runtime/src/input_fabric.rs`
- **`PointerModeMachine`:**
  - State:
    ```rust
    pub enum PointerConstraintMode {
        Free,
        Confined(RectLayout),
        Locked(PointerLockReason),
    }
    pub enum PointerLockReason {
        ClipPoint,           // ClipCursor dengan lebar <= 2 && tinggi <= 2 (termasuk 0x0 / 1x1)
        CursorWarp,          // SetCursorPos berulang ke titik tetap (>= 3 kali dalam 250 ms) saat kursor tersembunyi
        DirectInputExclusive,// IDirectInputDevice8::SetCooperativeLevel(DISCL_EXCLUSIVE) aktif pada mouse
    }
    ```
  - **Aturan Transisi Deterministik:**
    1. `ClipCursor(None)` -> bersihkan `clip_rect`; jika tidak ada `DirectInputExclusive`, transisi ke `Free` (reset counter warp).
    2. `ClipCursor(Some(rect))` -> simpan `clip_rect`:
       - Jika `rect.right - rect.left <= 2 && rect.bottom - rect.top <= 2` -> `Locked(ClipPoint)`.
       - Jika `rect` lebih besar (`width > 2 || height > 2`) -> **`Confined(rect)`** (termasuk ketika kursor OS disembunyikan untuk *software cursor* di UI/RTS/MOBA/papan strategi — `wl_pointer.motion` tetap aktif agar *software cursor* dan drag tidak pernah membeku!).
    3. `ShowCursor` / `SetCursor` berubah:
       - Mengubah visibilitas kursor OS secara independen tanpa memaksa `Confined` menjadi `Locked`.
       - Jika `cursor_hidden` berubah dari `true -> false` sementara mode saat ini `Locked(CursorWarp)` -> turun ke `Confined(clip_rect)` (jika `clip_rect` ada) atau `Free`.
    4. `SetCursorPos(x, y, now_ms)`:
       - Rekam posisi baru. Jika `cursor_hidden == true` dan game memanggil `SetCursorPos` ke koordinat dalam radius `<= 4 px` dari posisi warp sebelumnya `>= 3` kali dalam jendela `250 ms` sementara pernah ada gerak mouse di antaranya -> naik ke `Locked(CursorWarp)` (mendukung game FPS/DirectInput lama yang memakai `ClipCursor(&full_rect)` + *center-warp* tanpa `ClipCursor(1x1)`).
    5. `FocusLost` (`wl_keyboard.leave`) / `WindowDestroyed` -> selalu paksa transisi ke `Free`, bersihkan *warp counter* dan `capture_hwnd`, serta lepaskan seluruh tombol/modifier tertahan (`WM_KEYUP` + `WM_*BUTTONUP` sintetis pada `FocusLost`).
    6. `SurfaceLeave` (`wl_pointer.leave`) -> **TIDAK** menghapus `capture_hwnd` maupun `clip_rect` (karena event `leave` transien dapat muncul saat peralihan constraint atau ketika drag menyentuh tepi jendela); hanya menandai `pointer_inside = false` dan mereset `has_cursor_pos` + akumulator fraksi relatif.
  - **Invarian Visibilitas Kursor OS & `cursor_pos` saat `Locked`:**
    - `should_hide_os_cursor = cursor_display_count < 0 || current_cursor == 0 || matches!(mode, Locked(_))`.
    - Pada mode `Confined(rect)`, kursor OS mengikuti `cursor_display_count` / `current_cursor` dan pointer tetap bebas bergerak di dalam jendela.
    - Selama `Locked(_)`: `cursor_pos` tetap tertahan di titik lock/warp saat `raw_mouse_registered == true` (sehingga tidak melenceng keluar batas), atau digeser sementara oleh delta relatif bila `!raw_mouse_registered` (game legacy `GetCursorPos`/`SetCursorPos`). Saat melepas `Locked(_)`, kirim `zwp_locked_pointer_v1.set_cursor_position_hint` (koordinat logis dari `cursor_pos`) sebelum menghancurkan proxy `locked_pointer`.

- **`DualChannelCoalescer` (Siap 8000Hz) & Flag Registrasi RawInput:**
  - Menerima batch per-`wl_pointer.frame` berisi `motion`, `relative_delta`, `buttons`, `scroll_v120`, `scroll_h120`.
  - **Flag `RegisterRawInputDevices`:** melacak pendaftaran dan flag per jenis perangkat (Mouse `usage=2`, Keyboard `usage=6`, HID Gamepad/Joystick `usage=4|5`):
    - `RIDEV_REMOVE (0x0000_0001)` -> mencabut pendaftaran perangkat tersebut.
    - `RIDEV_NOLEGACY (0x0000_0030)` -> menekan pesan legacy `WM_MOUSEMOVE`/`WM_*BUTTON*` (untuk mouse) atau `WM_KEYDOWN`/`WM_KEYUP` (untuk keyboard) agar tidak terjadi input ganda.
    - `RIDEV_INPUTSINK (0x0000_0100)` -> tetap mengirim `WM_INPUT` dengan `wParam = RIM_INPUTSINK (1)` meski jendela tidak fokus.
  - **Aturan Coalescing `WM_MOUSEMOVE`:** saat antrean pesan sudah memiliki `WM_MOUSEMOVE` terakhir pada ekor untuk `hwnd` yang sama dengan `w_param` (bitmask tombol + modifier) identik dan belum dipisahkan oleh event non-motion (`WM_*BUTTONDOWN/UP`, `WM_MOUSEWHEEL`, `WM_KEYDOWN/UP`), timpa koordinat `(pt, l_param, time)` pesan ekor tersebut alih-alih menambah duplikat.
  - **Paket `RAWINPUT` Terdiskriminasi & 8-Byte Aligned:**
    - `RawInputPacket::Mouse` -> `48 byte` (`RawInputHeaderLayout` 24B + `RawMouseLayout` 24B, `RIM_TYPEMOUSE = 0`).
    - `RawInputPacket::Keyboard` -> `40 byte` (`RawInputHeaderLayout` 24B + `RawKeyboardLayout` 16B, `RIM_TYPEKEYBOARD = 1`).
    - `RawInputPacket::Hid` -> `48 byte` (`RawInputHeaderLayout` 24B + `dwSizeHid: u32` + `dwCount: u32` + `data: [u8; 16]`, `RIM_TYPEHID = 2`).
  - **Aturan Raw Delta & Antrean:** simpan akumulator fraksional `f64` (`rel_rem_x`, `rel_rem_y`) tanpa pembulatan hilang. Penulisan ke `HRAWINPUT` store (2048 entri, lookup non-destruktif berbasis `hraw` unik non-nol) dan `GetRawInputBuffer` queue (512 entri, variabel stride ter-align 8 byte) **hanya aktif ketika jenis perangkat terkait terdaftar** (menghindari penumpukan bagi game non-RawInput dan menjaga tidak ada *starvation* maupun *double-counting*). Saat pointer berada di mode `Confined` atau `Free`, posisi absolut `cursor_pos` selalu berasal dari `wl_pointer.motion`.

#### 6.1.2 Upgrade Protokol Wayland (`wayland_protocol.rs` & `wayland_client.rs`)
- **Naikkan `WL_SEAT_MAX_VERSION` dari `5` menjadi `8`:**
  - Perluas `WlPointerListener` menjadi 10 callback (`80 byte` + `size_of` assert): menambahkan `axis_value120: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, i32)` (EV[9] `wl_pointer` v8). `WlKeyboardListener` tetap 6 callback (`48 byte`, identik hingga v8).
  - Saat bind `wl_seat`, gunakan `version.min(WL_SEAT_MAX_VERSION)` agar compositor lama (v5..v7) tetap kompatibel penuh.
- **Batching `wl_pointer.frame` & Prioritas Scroll v8 -> v5 -> v1:**
  - Tambahkan `PendingPointerFrame` di `RegistryGlobals`. Callback `motion`, `button`, `axis`, `axis_discrete`, `axis_value120` mengisi `PendingPointerFrame`, dan `on_ptr_frame` (EV[5]) menerbitkannya secara atomik sebagai satu unit (atau langsung terbit jika versi `wl_pointer < 5`).
  - Prioritas sumbu gulir per frame (vertikal `axis == 0` & horizontal `axis == 1`):
    1. `axis_value120` (v8): gunakan langsung (vertikal dinegasikan ke konvensi Win32 `+120` = atas, horizontal langsung sesuai `WM_MOUSEHWHEEL`).
    2. `axis_discrete` (v5): `discrete * 120` (vertikal dinegasikan).
    3. `axis` (v1..v4 fallback): `(-value * 8.0).round()` untuk vertikal, `(value * 8.0).round()` untuk horizontal (dengan penjaga `±1` bila input non-nol sangat kecil seperti touchpad).
- **Dukungan `zwp_pointer_constraints_v1.confine_pointer`:**
  - Tambah konstanta `ZWP_PTR_CONSTRAINTS_CONFINE_POINTER = 2` (REQ[2] signature `"noo?ou"`), `ZWP_CONFINED_PTR_DESTROY = 0`, `ZWP_CONFINED_PTR_SET_REGION = 1`, dan `ZwpConfinedPointerListener` (`confined`, `unconfined`, `16 byte`).
  - Tambah interface `zwp_confined_pointer_v1` pada `UnstablePointerInterfaces`.
  - Metode tunggal `WaylandConnection::apply_pointer_constraint(window, mode)`: **selalu menghancurkan proxy constraint aktif sebelumnya (`locked_pointer` atau `confined_pointer`) sebelum membuat yang baru** (wajib sesuai spesifikasi `pointer-constraints-unstable-v1.xml` yang melarang 2 constraint aktif pada pasangan `(surface, pointer)` yang sama).
  - Jika compositor tidak menyediakan `zwp_pointer_constraints_v1`, fallback aman tanpa error ke mode *software clamping* pada `cursor_pos`.

#### 6.1.3 Modul Terpisah `crates/wayland-runner/src/input_hub.rs` & Pembersihan `user32_api.rs`
- Memisahkan pengelolaan state input (pointer FSM, coalescing, raw input store/buffer, keyboard/mouse atomic bitmap, capture, clip rect, `GetRawInputDeviceList`/`GetRawInputDeviceInfoW`, `GetClipCursor`, `DragDetect`, `SwapMouseButton`) dari `user32_api.rs` ke `input_hub.rs`.
- **`GetRawInputDeviceList` & `GetRawInputDeviceInfoW`:**
  - `GetRawInputDeviceList` mengembalikan daftar perangkat nyata: Mouse (`hDevice=1`, `RIM_TYPEMOUSE=0`), Keyboard (`hDevice=2`, `RIM_TYPEKEYBOARD=1`), dan setiap gamepad HID aktif (`hDevice=0x100 + slot`, `RIM_TYPEHID=2`, diisi di Wave 3).
  - `GetRawInputDeviceInfoW` menangani `RIDI_DEVICENAME (0x20000007)`, `RIDI_DEVICEINFO (0x2000000b)` (`RID_DEVICE_INFO` 32 byte untuk Mouse/Keyboard/HID), dan `RIDI_PREPARSEDDATA (0x20000005)`.
- **`DragDetect(hwnd, pt)` & `GetClipCursor(rect)`:**
  - `GetClipCursor` mengisi `rect` dari `PointerModeMachine::active_clip_rect()` (atau dimensi monitor utama bila `Free`).
  - `DragDetect` memompa event Wayland non-blocking singkat hingga tombol kiri dilepas (`false`) atau posisi kursor bergeser melebihi `SM_CXDRAG`/`SM_CYDRAG` (`4 px`, mengembalikan `true`).
- **Verifikasi Empiris Bug Drag Kartu (Bagian Wajib Wave 1):**
  - Sebelum menutup Wave 1, lakukan 1 sesi verifikasi terarah pada game target (`StarRail.exe`, Perang Mata Uang / `GridFight`) untuk memverifikasi apakah perbaikan `Confined` vs `Locked` + `WM_MOUSEMOVE` coalescing + `GetRawInputDeviceList`/`GetClipCursor` langsung membereskan klik-tahan-drag. Jika drag masih gagal pada skenario spesifik (mis. koordinat `ScreenToClient`/`ClientToScreen` non-nol, `WM_NCHITTEST`, atau urutan `WM_LBUTTONDOWN` vs `WM_INPUT`), diagnosa secara empiris (`AGENTS.md` §9) dan kunci perbaikannya via TDD dalam Wave 1 sebelum lanjut ke Wave 2.

---

### Wave 2: Kursor Hardware Kustom Game (`wl_shm` LRU Cache + GDI DIB Engine)

#### 6.2.1 Konverter Bitmap Kursor `#![no_std]` di `crates/windows-runtime/src/cursor_bitmap.rs`
- Struct ABI `BitmapInfoHeaderLayout` (`40 byte`, `size_of`/`offset_of!` asserts), `IconInfoLayout` (`32 byte` x64: `f_icon: i32`, `x_hotspot: u32`, `y_hotspot: u32`, `pad0: u32`, `hbm_mask: u64`, `hbm_color: u64`), `BitmapObjectLayout` (`32 byte` untuk `GetObjectW`).
- Fungsi murni `#![no_std]` `convert_icon_to_argb8888(...) -> Option<ConvertedCursor>` (Miri-verified):
  - Mendukung `hbmColor` 32bpp BGRA (menangani tinggi positif = *bottom-up* dan tinggi negatif = *top-down*; bila seluruh piksel memiliki alpha `0` namun ada piksel RGB non-nol, gunakan `hbmMask` 1bpp AND-mask untuk menentukan alpha `0xFF` vs `0x00`), 24bpp BGR + 1bpp AND-mask, serta kursor monokrom murni (`hbmColor == 0`, `hbmMask` tinggi `2×H` = AND+XOR mask).
  - Mengonversi setiap piksel ke **premultiplied `WL_SHM_FORMAT_ARGB8888`** (wajib sesuai spesifikasi Wayland `wl_shm`).
  - Memvalidasi & membatasi dimensi maksimal `256×256` (mengembalikan `None` bila `width == 0 || height == 0 || width > 256 || height > 256`), meng-clamp hotspot ke `0..width` & `0..height`, serta menghitung hash **FNV-1a 64-bit** atas `(width, height, hotspot_x, hotspot_y, pixels)`.

#### 6.2.2 GDI Bitmap & DIB Store di `crates/wayland-runner/src/gdi_bitmap.rs`
- Diintegrasikan ke `gdi32_api.rs`:
  - `CreateDIBSection(hdc, pbmi, usage, ppv_bits, hsection, offset)` -> membaca `BITMAPINFOHEADER`, mengalokasikan buffer piksel via `win64_heap_alloc` (agar kode PE guest dapat menulis piksel RGBA langsung ke `*ppv_bits` secara aman dan dapat dibaca kembali oleh host!), mendaftarkan handle `HBITMAP` (rentang `0x0060_0001..`) ke `GDI_BITMAP_TABLE` (batas kapasitas 4096 bitmap aktif dengan penggusuran/bebas memori aman saat `DeleteObject`).
  - `CreateBitmap(w, h, planes, bpp, bits)` & `CreateCompatibleBitmap(hdc, w, h)` -> mendaftarkan bitmap terkelola dan menyalin `bits` awal bila non-null.
  - `GetObjectW` / `GetObjectA` -> mengisi `BITMAP` (`32 byte`) untuk handle `HBITMAP` yang terdaftar.
  - `GetDIBits` / `SetDIBits` -> menyalin baris piksel antar buffer guest dan `GDI_BITMAP_TABLE` dengan validasi ukuran aman.
  - `DeleteObject` -> membebaskan buffer & menghapus entri dari `GDI_BITMAP_TABLE` (hanya membebaskan buffer jika tidak sedang dipakai langsung; `CreateIconIndirect` melakukan *snapshot* piksel ke `CursorStore` sehingga `DeleteObject(hbmColor)` oleh game segera setelah `CreateIconIndirect` tidak menyebabkan *use-after-free*!).

#### 6.2.3 Wayland `wl_shm` Hardware Cursor Cache (`wayland_protocol.rs`, `wayland_client.rs`, `user32_api.rs`)
- **Protokol Wayland (`wayland_protocol.rs`):**
  - Bind global `wl_shm` (`v1`/`v2`), simpan interface `'static` untuk `wl_shm`, `wl_shm_pool`, `wl_buffer` (mengambil `wl_shm_interface`, `wl_shm_pool_interface`, `wl_buffer_interface` langsung dari simbol `libwayland-client.so.0` atau descriptor statis XML).
  - Opcode terverifikasi XML: `WL_SHM_CREATE_POOL = 0`, `WL_SHM_RELEASE = 1`, `WL_SHM_POOL_CREATE_BUFFER = 0`, `WL_SHM_POOL_DESTROY = 1`, `WL_BUFFER_DESTROY = 0`, `WL_SURFACE_ATTACH = 1`, `WL_SURFACE_DAMAGE = 2`, `WL_SURFACE_COMMIT = 6`, `WL_SURFACE_SET_BUFFER_SCALE = 8`, `WL_SURFACE_DAMAGE_BUFFER = 9`, `WL_SHM_FORMAT_ARGB8888 = 0`.
- **`CursorSurfaceCache` (16-Slot LRU berbasis Hash FNV-1a):**
  - Satu `cursor_surface: wl_surface` khusus dibuat sekali saat `wl_compositor` & `wl_shm` tersedia, dilengkapi `cursor_viewport: wp_viewport` opsional (jika compositor menyediakan `wp_viewporter`).
  - **Skala Fractional HiDPI 1:1:** Saat `wp_viewporter` tersedia dan skala jendela aktif `scale_120 != 120`, `cursor_viewport.set_destination(logical_w, logical_h)` dipakai dengan `logical_w = ((w * 120 + scale_120 / 2) / scale_120).max(1)` (serta hotspot logis `hx_log = (hx * 120 + scale_120 / 2) / scale_120`, `hy_log = (hy * 120 + scale_120 / 2) / scale_120`) sehingga kursor kustom tampil tajam 1:1 piksel fisik pada semua skala fraksional (`1.25×`, `1.5×`, `2.0×`). Jika `wp_viewporter` tidak tersedia, fallback ke skala `1` (`logical = physical`).
  - Setiap entri cache menyimpan: `key: (u64 /* hash */, u32 /* w */, u32 /* h */)`, `memfd`, `mmap_ptr`, `wl_shm_pool`, `wl_buffer`, `in_use_by_compositor: AtomicBool` (di-clear pada callback `wl_buffer.release`).
  - Saat `user32!SetCursor(hcursor)` dipanggil:
    1. Jika `hcursor == 0` atau pointer tersembunyi/terkunci -> `wl_pointer.set_cursor(enter_serial, NULL, 0, 0)`.
    2. Jika `hcursor` adalah kursor kustom hasil `CreateIconIndirect` -> cari di LRU cache (O(1) *hit* tanpa `memfd_create` ulang!). Jika *miss*, buat `memfd_create("cursor-shm", MFD_CLOEXEC)`, `ftruncate`, `mmap`, tulis premultiplied ARGB8888, buat `wl_shm_pool` -> `wl_buffer`, lalu `wl_surface.attach` + `damage_buffer` + `wp_viewport.set_destination` (bila ada) + `commit` + `wl_pointer.set_cursor(enter_serial, cursor_surface, hx_log, hy_log)` + `display_flush`.
    3. Jika `hcursor` adalah kursor sistem standar dari `LoadCursorA/W` (`IDC_ARROW`, `IDC_IBEAM`, `IDC_HAND`, `IDC_WAIT`, `IDC_CROSS`, `IDC_NO`, `IDC_SIZEALL`, `IDC_SIZENS`, `IDC_SIZEWE`, `IDC_SIZENWSE`, `IDC_SIZENESW`) -> gunakan `wp_cursor_shape_device_v1.set_shape(enter_serial, shape_enum)` (atau kursor default bila compositor belum mendukung `wp_cursor_shape_v1`).
  - `DestroyIcon` / `DestroyCursor` menghapus entri dari tabel `CursorStore` dan mereset `current_cursor` ke `DEFAULT_CURSOR_HANDLE` bila handle yang dihapus sedang aktif.
  - `GetIconInfo(hicon, piconinfo)` mengisi `IconInfoLayout` valid untuk kursor kustom maupun standar.
  - Seluruh proxy `wl_buffer`, `wl_shm_pool`, `cursor_surface`, `wl_shm` (dan `munmap`/`close(memfd)`) dihancurkan bersih saat `WaylandConnection::drop`.

---

### Wave 3: Unified `inotify` + `evdev` Gamepad Hub — XInput, DirectInput 8, & HID/SetupAPI

#### 6.3.1 Model Kanonik Gamepad & Sintesis HID `#![no_std]` (`crates/windows-runtime/src/hid_gamepad.rs`)
- **`CanonicalGamepadState` (hingga 8 slot aktif, slot `0..4` juga dipetakan ke XInput):**
  - Identitas: `connected: bool`, `hw_vendor_id: u16`, `hw_product_id: u16` (internal `EvdevHub` untuk normalisasi sumbu), `hid_vendor_id: u16`, `hid_product_id: u16` (identitas **Universal Standard HID Gamepad** — Keputusan Produk Opsi A: `0x045E:0x02FF` untuk slot XInput `0..4` ber-tag `&IG_00..03`, dan `0x1209:0x0001` untuk slot generik `4..8`, sehingga game selalu memakai parser standar `HidP_*` tanpa salah mengasumsikan paket biner vendor 64–78 byte), `version: u16`, `name_utf8: [u8; 128]` (tetap membawa nama asli dari `EVIOCGNAME`), `serial_utf8: [u8; 64]`, `generation: u32` (naik tiap ada perubahan input).
  - Input terstandarisasi: `buttons_mask: u32` (hingga 32 tombol), `xinput_buttons: u16`, `guide_pressed: bool`, 6 sumbu ternormalisasi (`lx, ly, rx, ry: i16`, `lt, rt: u8`), dan POV hat 8-arah (`pov_hundredths_deg: u32`, `0xFFFF_FFFF` = tengah, `0, 4500, 9000, ..., 31500`).
  - Rumble: `rumble_left: u16`, `rumble_right: u16`.
- **Proyeksi ABI Miri-verified (`#[repr(C)]` + `size_of`/`offset_of!` asserts):**
  1. **XInput:** proyeksi langsung ke `XInputStateLayout` yang sudah ada di `xinput_types.rs`.
  2. **DirectInput 8:**
     - `DiMouseStateLayout` (`DIMOUSESTATE`, `16 byte`) & `DiMouseState2Layout` (`DIMOUSESTATE2`, `20 byte`).
     - `DiJoyStateLayout` (`DIJOYSTATE`, `80 byte`: `lX, lY, lZ, lRx, lRy, lRz`, `rglSlider[2]`, `rgdwPOV[4]`, `rgbButtons[32]`).
     - `DiJoyState2Layout` (`DIJOYSTATE2`, `272 byte`: mencakup 128 tombol & vektor kecepatan/akselerasi).
     - `DiDeviceObjectDataLayout` (`DIDEVICEOBJECTDATA`, `24 byte` x64: `dwOfs: u32`, `dwData: u32`, `dwTimeStamp: u32`, `dwSequence: u32`, `uAppData: usize`).
     - `DiDeviceInstanceWLayout` (`DIDEVICEINSTANCEW`, **`1100 byte`**: `dwSize:4, guidInstance:16, guidProduct:16, dwDevType:4, tszInstanceName:[u16;260]=520, tszProductName:[u16;260]=520, guidFFDriver:16, wUsagePage:2, wUsage:2`; DX3 subset = `1080 byte`) & `DiDeviceInstanceALayout` (`DIDEVICEINSTANCEA`, **`580 byte`**: `4+16+16+4+260+260+16+2+2`; DX3 subset = `560 byte`). `GetDeviceInfo` & `EnumDevices` memvalidasi `dwSize` (menerima ukuran penuh maupun DX3) dan hanya menulis sepanjang `dwSize`.
     - `DiDevCapsLayout` (`DIDEVCAPS`, `44 byte`).
     - Konversi rentang sumbu mengikuti `DIPROP_RANGE` (`lMin..lMax`, default `0..65535` atau `-32768..32767` sesuai properti yang diset game) + `DIPROP_DEADZONE` (`0..10000`).
  3. **HID & Preparsed Descriptor:**
     - `HidAttributesLayout` (`HIDD_ATTRIBUTES`, `12 byte`: `size`, `vendor_id`, `product_id`, `version_number`).
     - `HidCapsLayout` (`HIDP_CAPS`, `64 byte`: `usage=0x05` Gamepad, `usage_page=0x01` Generic Desktop, `input_report_byte_length=16`, `output_report_byte_length=8`, `number_input_button_caps=1`, `number_input_value_caps=7`, `number_input_data_indices=23`).
     - `HidButtonCapsLayout` (`HIDP_BUTTON_CAPS`, `72 byte`), `HidValueCapsLayout` (`HIDP_VALUE_CAPS`, `72 byte`), `HidDataLayout` (`HIDP_DATA`, **`8 byte`** pada x86 & x64: `data_index: u16`, `reserved: u16`, `raw_value: u32`).
     - Encoder laporan input HID 16-byte kanonik (`ReportId=1`, 16 tombol pada byte 1..3, 6 sumbu 16-bit/8-bit + hat 4-bit pada byte 3..15) dan output report rumble 8-byte kanonik (`[report_id=1, left_lo, left_hi, right_lo, right_hi, duration_10ms, 0, 0]`).
     - Decoder lengkap untuk `HidP_GetData`, `HidP_GetUsageValue`, `HidP_GetScaledUsageValue`, dan `HidP_GetUsagesEx` di atas laporan HID 16-byte kanonik.
     - **Anti-Double-Input Tagging (`&IG_00`..`&IG_03`):** Slot `0..4` yang diekspos melalui XInput wajib membawa penanda `&IG_00`..`&IG_03` pada path perangkat HID (`\\?\hid#vid_XXXX&pid_YYYY&ig_0N#...`) dan pada properti DirectInput `DIPROP_GUIDANDPATH`, sesuai kontrak resmi Windows agar game multi-API tidak menggandakan input XInput + DirectInput/HID.

#### 6.3.2 Backend `inotify` + `evdev` (`crates/wayland-runner/src/evdev_hub.rs`)
- **Model Threading Pull-Driven (Nol Thread Tambahan, Nol Inversi Lock):**
  - `EvdevHub` **tidak** memunculkan thread latar belakang terpisah; seluruh pembacaan non-blocking `inotify` dan `evdev` dipicu pada jalur pull (`pump_wayland_into_state` tiap frame `PeekMessage`/`GetRawInputBuffer`, `XInputGetState`, `IDirectInputDevice8::Poll`/`GetDeviceState`, dan `HidDeviceHook::read_report`). Dengan demikian urutan lock `USER32_STATE -> GDI_BITMAP_TABLE -> EVDEV_HUB` pada §5.1 tidak pernah terbalik.
- Menggantikan pemindaian direktori berulang dengan **`inotify_init1(IN_NONBLOCK | IN_CLOEXEC)`** + `inotify_add_watch("/dev/input", IN_CREATE | IN_DELETE | IN_ATTRIB)`:
  - Pemindaian awal dilakukan sekali saat inisialisasi; setelah itu `evdev_hub` hanya memindai ulang `/dev/input/event*` ketika `inotify` melaporkan ada perangkat masuk/keluar/perubahan izin (0% CPU overhead saat idle, hotplug instan!).
- Introspesksi kernel `ioctl`:
  - `EVIOCGID` (`0x8008_4502`) -> `vendor_id`, `product_id`, `version`, `bustype`.
  - `EVIOCGNAME(128)` -> nama perangkat asli (mis. `"Microsoft Xbox Controller"`, `"Sony DualSense Wireless Controller"`).
  - `EVIOCGBIT(0)` / `EVIOCGBIT(EV_KEY)` / `EVIOCGBIT(EV_ABS)` / `EVIOCGBIT(EV_FF)` -> memfilter ketat hanya gamepad/joystick (`BTN_GAMEPAD`/`BTN_SOUTH` atau `BTN_JOYSTICK`/`BTN_TRIGGER` + minimal 2 sumbu analog; menolak tegas keyboard, mouse, touchpad, tombol power, sensor akselerometer).
  - `EVIOCGABS(code)` -> membaca rentang `minimum`/`maximum`/`flat` perangkat keras nyata untuk semua sumbu (`ABS_X`, `ABS_Y`, `ABS_Z`, `ABS_RX`, `ABS_RY`, `ABS_RZ`, `ABS_HAT0X`, `ABS_HAT0Y`).
  - Mendukung layout standar Xbox/SDL/kernel-hid (`BTN_SOUTH/EAST/NORTH/WEST`, `BTN_TL/TR/TL2/TR2`, `BTN_SELECT/START/MODE/THUMBL/THUMBR`, `BTN_DPAD_*`, plus tombol joystick tambahan `BTN_TRIGGER..BTN_DEAD`) dan feedback getaran `EVIOCSFF` (`FF_RUMBLE`).
- **Isolasi Test Unit:** `EvdevHub::new_for_dir(path)` menerima direktori kustom sehingga seluruh test unit (termasuk test `xinput_api` yang sebelumnya membaca `/dev/input` host) berjalan 100% deterministik pada direktori sementara terisolasi tanpa terpengaruh controller fisik yang tercolok di mesin developer.

#### 6.3.3 Tiga Proyeksi API Windows
1. **`xinput_api.rs`:** Diproyeksikan langsung dari `EvdevHub` slot `0..4` (`XInputGetState`, `#100 XInputGetStateEx`, `XInputSetState`, `XInputGetCapabilities`, `XInputGetBatteryInformation`, `XInputEnable`, `XInputGetKeystroke`, `XInputGetDSoundAudioDeviceGuids`).
2. **`dinput8_api.rs` (didaftarkan via `extra_builtins` sebagai `dinput8.dll`):**
   - Implementasi `DirectInput8Create(hinst, version, riid, ppv_out, punk_outer)` mendukung `IID_IDirectInput8W` (`BF798031-483A-4DA2-AA99-5D64ED369700`) dan `IID_IDirectInput8A` (`BF798030-483A-4DA2-AA99-5D64ED369700`).
   - Vtable COM nyata `IDirectInput8W`/`A` (11 slot: `QueryInterface`, `AddRef`, `Release`, `CreateDevice`, `EnumDevices`, `GetDeviceStatus`, `RunControlPanel`, `Initialize`, `FindDevice`, `EnumDevicesBySemantics`, `ConfigureDevices`).
   - Vtable COM nyata `IDirectInputDevice8W`/`A` (32 slot sesuai `dinput.h`): `GetCapabilities`, `EnumObjects`, `GetProperty`, `SetProperty`, `Acquire`, `Unacquire`, `GetDeviceState`, `GetDeviceData`, `SetDataFormat`, `SetEventNotification`, `SetCooperativeLevel` (bila `DISCL_EXCLUSIVE` pada `GUID_SysMouse`, meneruskan `DirectInputExclusive` ke `PointerModeMachine`!), `GetObjectInfo`, `GetDeviceInfo`, `RunControlPanel`, `Initialize`, `CreateEffect`, `EnumEffects`, `GetEffectInfo`, `GetForceFeedbackState`, `SendForceFeedbackCommand`, `EnumCreatedEffectObjects`, `Escape`, `Poll`, `SendDeviceData`, plus stub aman `DIERR_UNSUPPORTED` untuk method langka (`BuildActionMap`, `SetActionMap`, `GetImageInfo`).
   - Perangkat yang didukung: `GUID_SysMouse` (membaca delta + tombol + scroll dari `InputHub`), `GUID_SysKeyboard` (membaca 256-byte DIK scancode table dari `InputHub`), dan seluruh gamepad aktif dari `EvdevHub` (GUID deterministik `0x4449_0000 + slot`).
3. **`hid_api.rs` + `setupapi_hid_api.rs` + `linux-host::HidDeviceHook`:**
   - Di `crates/linux-host/src/hid_hook.rs` (`#![no_std]`): trait `HidDeviceHook` dipasang opsional di `RunnerOptions::hid_device_hook`:
     - `open_device(&self, path_utf8: &[u8], overlapped: bool) -> Option<u64>` (mencocokkan prefix `\\?\hid#vid_...` case-insensitive -> mengembalikan handle perangkat sintetis rentang `0x5400_0000_0000_0001..` dengan status `last_read_gen` & mode `overlapped` per-handle).
     - `read_report(&self, handle: u64, dst: &mut [u8], overlapped: bool) -> HidReadOutcome`:
       - `Ready(usize)`: jika `generation > last_read_gen` (atau pembacaan pertama), tulis laporan HID 16-byte terbaru dan naikkan `last_read_gen`.
       - **Sinkron (`overlapped == false`):** jika belum ada perubahan baru, lakukan `poll(evdev_fd, ...)` hingga event `evdev` baru masuk atau handle ditutup (mencegah 100% CPU spin pada thread pembaca HID dedikasi).
       - **Asinkron (`overlapped == true` / `FILE_FLAG_OVERLAPPED`):** jika belum ada perubahan baru, kembalikan `Pending` -> `ReadFile` mengembalikan `0` dengan `ERROR_IO_PENDING (997)`; `GetOverlappedResult` memanggil `HidDeviceHook::poll_overlapped(handle, wait_flag, dst)` yang menunggu `evdev_fd` secara bersih dan menyelesaikan `OVERLAPPED` (`complete_overlapped_io` + sinyal `hEvent`), serta mendukung `CancelIo` / `CancelIoEx`.
     - `write_report(&self, handle: u64, src: &[u8]) -> Option<usize>` (mem-parse output report rumble 8-byte kanonik dan meneruskannya ke `FF_RUMBLE` di `EvdevHub`).
     - `close_device(&self, handle: u64) -> bool` (membatalkan wait aktif & melepaskan slot handle).
   - `win64_api.rs` mengarahkan `CreateFileW`/`CreateFileA` (untuk path `\\?\hid#...`), `ReadFile`, `WriteFile`, `GetOverlappedResult`, `CancelIo`/`CancelIoEx`, dan `CloseHandle` pada rentang handle HID ke `HidDeviceHook` dengan overhead nol pada file normal (hanya cek prefix `\\?\` / rentang handle).
   - `setupapi_hid_api.rs` (didaftarkan sebagai `setupapi.dll` di `extra_builtins`, fallback ke `linux_host::dxvk_support_api::resolve_setupapi_symbol` untuk simbol di luar enumerasi HID): mengimplementasikan `SetupDiGetClassDevs{A,W}` (saat GUID == `GUID_DEVINTERFACE_HID` atau `DIGCF_ALLCLASSES`), `SetupDiEnumDeviceInterfaces`, `SetupDiGetDeviceInterfaceDetailW` (mengembalikan path `\\?\hid#vid_XXXX&pid_YYYY&ig_0N#slot_N#{4d1e55b2-f16f-11cf-88cb-001111000030}` untuk slot XInput `0..4`, atau tanpa `&ig_0N` untuk slot `4..8`), `SetupDiEnumDeviceInfo`, `SetupDiGetDeviceInstanceId{A,W}`, `SetupDiGetDeviceRegistryProperty{A,W}`, dan `SetupDiDestroyDeviceInfoList`.
   - `hid_api.rs` (didaftarkan sebagai `hid.dll` di `extra_builtins`, dengan fallback ke resolver `linux-host` untuk simbol tak dikenal agar cakupan Wave 5B tidak pernah berkurang): mengimplementasikan seluruh 19 simbol termasuk `HidD_GetHidGuid`, `HidD_GetAttributes`, `HidD_GetManufacturerString`, `HidD_GetProductString`, `HidD_GetSerialNumberString`, `HidD_GetPreparsedData`, `HidD_FreePreparsedData`, `HidP_GetCaps`, `HidP_GetButtonCaps`, `HidP_GetValueCaps`, `HidP_GetData`, `HidP_GetUsageValue`, `HidP_GetScaledUsageValue`, `HidP_GetUsagesEx`, `HidP_MaxDataListLength`, `HidP_SetUsages`, `HidP_SetUsageValue`, `HidD_SetOutputReport`, `HidD_GetFeature`.
   - `input_hub.rs` mengintegrasikan slot aktif `EvdevHub` ke `GetRawInputDeviceList` (`RIM_TYPEHID=2`), `GetRawInputDeviceInfoW` (`RIDI_DEVICENAME`, `RIDI_DEVICEINFO`, `RIDI_PREPARSEDDATA`), dan `WM_INPUT` HID saat game mendaftarkan `usUsagePage=1, usUsage=4|5` via `RegisterRawInputDevices`.

---

- **Keputusan Teknis yang Ditetapkan Saat Builder Check (untuk Verifikasi):**
  1. **Ukuran ABI SDK Windows Eksak (§6.3.1):** `DIDEVICEINSTANCEW = 1100 byte` (DX3 `1080`), `DIDEVICEINSTANCEA = 580 byte` (DX3 `560`), dan `HIDP_DATA = 8 byte` (bukan 16 byte).
  2. **Pelindungan *Software Cursor* & Drag Tepi Jendela (§6.1.1):** `ClipCursor(large_rect)` dengan kursor OS tersembunyi **tetap** di mode `Confined` (tidak dipromosikan otomatis ke `Locked`) agar game ber-*software cursor* tidak membeku; `wl_pointer.leave` tidak menghapus `SetCapture` atau `clip_rect` (hanya `FocusLost`/`WindowDestroyed`); saat melepas `Locked`, kirim `set_cursor_position_hint`.
  3. **Model Pull-Driven `EvdevHub` + Kontrak `ReadFile` Sinkron/`OVERLAPPED` (§6.3.2–§6.3.3):** Tanpa thread latar belakang terpisah agar urutan lock `USER32_STATE -> GDI_BITMAP_TABLE -> EVDEV_HUB` tidak pernah terbalik; `ReadFile` sinkron menunggu via `poll(evdev_fd)` (nol 100% CPU spin) dan `FILE_FLAG_OVERLAPPED` mendukung `ERROR_IO_PENDING` + `GetOverlappedResult` + `CancelIo`/`CancelIoEx`.
  4. **Flag RawInput & Paket Terdiskriminasi (§6.1.1):** Mendukung `RIDEV_NOLEGACY`, `RIDEV_REMOVE`, `RIDEV_INPUTSINK`, dan `RIM_TYPEKEYBOARD` (40B) di samping `RIM_TYPEMOUSE` (48B) & `RIM_TYPEHID` (48B), serta gating antrean buffer berdasarkan registrasi.
  5. **Skala Kursor `wl_shm` pada HiDPI Fraksional (§6.2.3):** Memakai `wp_viewport.set_destination` + penskalaan hotspot logis berdasarkan `scale_120` agar kursor kustom tajam 1:1 pada `1.25×`/`1.5×`/`2.0×`.
  6. **Cakupan Penuh 19 Simbol `hid.dll` (§6.3.3):** Mengimplementasikan `HidP_GetUsageValue`, `HidP_GetScaledUsageValue`, dan `HidP_GetUsagesEx` langsung atas laporan kanonik 16-byte + fallback aman ke `linux-host` agar tidak ada regresi simbol Wave 5B.

## 7. Ruang Keputusan yang Diserahkan ke Builder

- Penamaan internal struktur helper, detail pemecahan sub-file di dalam `crates/wayland-runner/src/`, dan urutan implementasi task TDD di dalam tiap Wave.
- Pilihan nilai konstanta rentang handle internal (`HBITMAP`, `HRAWINPUT`, `HDEVINFO`, `HID_HANDLE`) selama tidak bertabrakan dengan rentang handle yang sudah ada di `linux-host` dan `wayland-runner`.
- Pemetaan detail tombol khusus controller non-standar di atas himpunan standar Linux `BTN_SOUTH..BTN_THUMBR` dan `BTN_TRIGGER..BTN_DEAD`.

---

## 8. Kriteria Penerimaan & Gerbang Verifikasi

1. **Verifikasi Unit & Miri:**
   - Seluruh modul baru di `crates/windows-runtime` (`input_fabric`, `cursor_bitmap`, `hid_gamepad`) memiliki uji TDD lengkap (normal, boundary, error path, fuzz/property skenario transisi FSM & coalescing) dan lulus `cargo +nightly miri test -p portable-executable -p windows-runtime`.
   - Seluruh test workspace lulus (`cargo test --workspace`), termasuk saat gamepad fisik sedang tercolok di host.
2. **Gerbang Kualitas `AGENTS.md`:**
   - `cargo clippy --workspace --all-targets -- -D warnings` (0 warning, 0 `#[allow(...)]`).
   - `cargo build --release --workspace` dan `readelf -d target/release/win64-runner` (100% statis).
   - Audit statis 4 crate inti (`#![no_std]`, nol `std`/`libc`/`.unwrap()`/`.expect()`, header baris 1, nol pengidentifikasi terlarang).
3. **Verifikasi Live End-to-End (`StarRail.exe` di Wayland):**
   - **Wave 1:** Klik-tahan-drag kartu hero di Perang Mata Uang (`GridFight`) berhasil memindahkan kartu dengan mulus; kamera 3D terkunci (`Locked`) responsif; scroll wheel berfungsi di kamera 3D & daftar UI; Alt+Tab & tombol `Alt` melepas/memulihkan kursor tanpa tombol macet; 0 error `<RI> Failed to get input data`.
   - **Wave 2:** Kursor kustom bawaan game tampil tajam di layar login/menu/papan kartu (bukan sekadar panah sistem), tersembunyi saat kamera 3D terkunci, tanpa flicker/black-box dan tanpa kebocoran `memfd`/FD.
   - **Wave 3:** Controller fisik terdeteksi instan (hotplug `inotify`), bekerja pada jalur XInput, DirectInput 8, dan HID/RawInput, tidak mengganggu input Mouse+Keyboard saat berpindah mode kontrol, dan 0 crash.
