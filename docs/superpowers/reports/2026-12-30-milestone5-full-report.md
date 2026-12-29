<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Penutupan Akhir (Full Report) Milestone 5 — Penuntasan 41 Biner HSR, Visual Wayland Playable, IPC Split-Plane Chromium, & Zero-IPC Unified Input Fabric

- **Tanggal:** 2026-12-30
- **Status:** **SELESAI — Siap Tanda Tangan Penutupan (Sign-Off) Pemilik Proyek**
- **Branch / HEAD:** `main` @ `b90d1a8` (**114 commit** di depan `origin/main`, belum di-push)
- **Rentang Commit M5 Total:** `b67339a..b90d1a8` (`133 commit` sejak laporan historis Wave 5C `240b8a2`)
- **Spec Acuan:**
  - [2026-12-29-milestone5-full-plugins-visual-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone5-full-plugins-visual-playable-design.md)
  - [2026-12-29-wayland-fractional-scale-1to1-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-wayland-fractional-scale-1to1-design.md)
  - [2026-12-29-wayland-xkb-keyboard-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-wayland-xkb-keyboard-design.md)
  - [2026-12-29-chromium-ipc-split-plane-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-chromium-ipc-split-plane-design.md)
  - [2026-12-30-universal-input-fabric-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-universal-input-fabric-design.md)
- **Laporan Fase Sebelumnya:**
  - [2026-12-29-milestone5-wave5a-report.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/reports/2026-12-29-milestone5-wave5a-report.md)
  - [2026-12-29-milestone5-wave5b-report.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/reports/2026-12-29-milestone5-wave5b-report.md)
  - [2026-12-29-milestone5-wave5c-report.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/reports/2026-12-29-milestone5-wave5c-report.md) *(historis, titik `240b8a2` — telah dilampaui oleh laporan ini)*

---

## 1. Pernyataan Arsitektur Orisinal (Clean-Room)

Seluruh runtime, loader PE64, jembatan sinkronisasi kernel `/dev/ntsync`, lapisan IPC lintas-proses *split-plane*, implementasi DirectWrite/TrueType, klien Wayland, dan **Zero-IPC Unified Input Fabric** di repositori ini dirancang ulang dari nol dan dibangun murni secara *clean-room* di Rust tanpa menyertakan satu pun komponen, daemon terpusat, ataupun tambalan dari lapisan kompatibilitas eksternal mana pun. Empat crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]` tanpa `std` maupun `libc`, dan tidak menyentuh repositori saudara `dolphin-proton`.

---

## 2. Evaluasi Kriteria Kelulusan Milestone 5

| Kriteria Spec M5 | Target | Bukti Aktual pada `b90d1a8` | Status |
|---|---|---|---|
| `0 missing` OS pada seluruh 39 plugin DLL HSR + `StarRail.exe` + `ZFGameBrowser.exe` | 41/41 biner bersih (hanya impor disk eksternal) | E2E `wave_five_a_inspect_all_35_non_cef_plugins_and_starrail_has_zero_os_missing` & `wave_five_b_inspect_all_39_plugins_starrail_and_zfgamebrowser_has_zero_os_missing` lulus dalam `cargo test --workspace` (`36/36` E2E PASS). | **TERPENUHI** |
| Presentasi visual DX11 nyata di jendela Wayland | Frame DXVK `vkQueuePresentKHR` aktif + visual 1:1 | Live Round 64 (`PID 1448869`): `vkQueuePresentKHR frame=#7800 (rc=0)` stabil ~58–60 FPS di `NVIDIA GeForce GTX 1660 SUPER` (DXVK v3.2.1), fractional scaling 1:1 (`wp_viewporter`), 1 ikon asli `StarRail` di taskbar (nol ghost window). | **TERPENUHI** |
| Melewati `mhypbase.dll`, layar judul/login, WebView verifikasi, hingga dunia game playable | Login, OTP, Verifikasi Keamanan, world entry, audio, input | Seluruh alur terverifikasi live bersama user: login & WebView verifikasi keamanan/OTP Chromium tampil dan merespons keyboard/CTRL+V, modal **Pengumuman** aktif & teks anti-aliased tajam, masuk dunia game berjalan dengan audio PipeWire, drag kartu, scroll, kursor kustom, serta gamepad hotplug X/Y normal. | **TERPENUHI** |
| Batas tegas Keputusan 1A (`DriverMode::Safe`) | Nol pergantian `TEB↔KPCR` / `SIGILL` / struktur kernel palsu | Berjalan penuh di `--driver-mode=safe` tanpa memerlukan emulasi ring-0 `.sys`. | **TERPENUHI** |
| Disiplin kualitas `AGENTS.md` §1–§9 | `#![no_std]`, nol `#[allow]`, nol `.unwrap()`/`.expect()` inti, Miri 0 UB, `win64-runner` statis, disiplin debug `debug = true` | Audit statis 114/114 file `.rs` bersih; `cargo clippy --workspace --all-targets -- -D warnings` 0 warning; `win64-runner` 100% statis (`18M` dengan simbol debug rilis); Miri 0 UB. | **TERPENUHI** |

---

## 3. Ringkasan Kronologis Seluruh Pencapaian (`b67339a..b90d1a8`)

| Fase | Rentang Commit Utama | Perubahan Pokok |
|---|---|---|
| **Wave 5A** — 35 Plugin Non-CEF & Opsi 1A | `502df6a..4ac4d88` | `BuiltinPriority::FallbackAfterDisk`, forwarding `api-ms-win-crt-*` → `msvcrt.dll`, `vcruntime140.dll`/`msvcp140.dll`/`concrt140.dll`, `dinput8`/`secur32`/`userenv`/`wininet`/`cfgmgr32`, `SymbolRegistry::wave_five_a()` (**1.249 bernama + 90 ordinal**). |
| **Wave 5B** — Kelompok CEF & Ordinal | `6ed5598..f05628a` | `SymbolRegistry::wave_five_b()` (**1.713 bernama + 110 ordinal**), 20 modul tipis Windows (`cef_thin_modules_wave5b.rs`), 170+ simbol OS non-grafis (`cef_os_wave5b.rs`), `user32_wave5b`/`gdi32_wave5b`/`oleaut32` ordinal → **41/41 biner HSR `0 missing` OS**. |
| **Wave 5C Awal** — Token, CryptoAPI, SEH, Display, WASAPI | `a60a3c5..9204df5` | `token_crypto_wave5c.rs`, perbaikan `EnumDisplaySettingsW`, propagasi Static TLS (`LoadLibrary` ↔ `CreateThread`), `ws2_32` `select`/`poll`, `NtQueryInformationThread`, `RtlUnwindEx`, `OVERLAPPED`/IOCP/threadpool, Authenticode DER, WASAPI pacing, dan penutupan frontier `ExitProcess(0x901)`. |
| **Wayland 1:1 Scaling & Full Keyboard XKB** | `5416ce2..e709b4c` | `wp_viewporter` fractional scaling 1:1 + fullscreen otomatis (`3d786bc`, `d5eaf67`, `4b31ab6`), `libxkbcommon` keymap/modifier penuh (`4164017`, `4b672c2`, `e709b4c`), termasuk Ctrl+A, simbol, dan pelepasan modifier tertahan. |
| **WinHTTP & Async Timer** | `2138d13..2c09ec6` | `SetWaitableTimer` berbasis `/dev/ntsync`, penundaan dispatch WinHTTP saat `total_len > optional_len`, koreksi konstanta `WINHTTP_CALLBACK_STATUS_*`. |
| **Chromium IPC Split-Plane (Wave A, B, C)** | `a8d063a..73f57c4` | Named Pipes `AF_UNIX` lintas-proses dengan `cancel_eventfd` + `OVERLAPPED`, `CreateFileMapping`/`OpenFileMapping` bernama & `memfd_create` anonim, namespace `sun_path`-safe, CLI guest forwarding (`--`), pewarisan `/dev/ntsync` + `bInheritHandles` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `DuplicateHandle` peer-to-peer via `SCM_RIGHTS`, `JobObject` `KILL_ON_JOB_CLOSE`, API-set appmodel/downlevel-shell32, dan test integrasi 2-proses nyata (`5e1f2be`). |
| **DirectWrite/TrueType, Disiplin Debug, & Optimasi Performa** | `1b56a4b..3579276` | Disiplin `AGENTS.md` §9 + `debug = true` pada `[profile.release]` (`8136496`), parser SFNT TrueType `#![no_std]` & rasterizer scanline (`23d0527`), `LocalFontFileLoader`/outline/rasterisasi DirectWrite (`4c36f00`), `CERT_INFO`/`CERT_CHAIN_CONTEXT` X.509 (`03901aa`, `2d86977`), `InitSecurityInterface` SSPI (`7f7526d`), clipboard lintas-proses (`ef7e338`), fast-path O(1) path/heap `rdgsbase`/slab 256KB (`1e45c47`, `e25629a`, `72eb799`), persistensi registry prefix (`3579276`), dan perbaikan `zwp_relative_pointer_v1` (`e94c89e`). |
| **Zero-IPC Unified Input Fabric (Wave 1–3)** | `b7e6557..55329d6` | **Wave 1:** `PointerModeMachine` (`Free`/`Confined`/`Locked`), `DualChannelCoalescer`, `wl_pointer` v8 (`frame` + `axis_value120`), `confine_pointer`, `InputHub` + `AtomicKeyBitmap`, perbaikan bug drag kartu (`ee0e1a7..3fce49a`). **Wave 2:** konverter bitmap kursor `#![no_std]` + FNV-1a, store DIB GDI (`CreateDIBSection`/`CreateBitmap`/`GetObjectW`/`Get-SetDIBits`), cache `wl_shm` LRU 16-slot + `SM_CXCURSOR`/`SM_CYCURSOR` (`4dab9e4..42dd8e2`). **Wave 3:** model kanonik gamepad + ABI DInput8 + codec HID (`hid_gamepad.rs`), `HidDeviceHook` `#![no_std]` sync/`OVERLAPPED`, `evdev_hub` (`inotify` + `FF_RUMBLE`), `dinput8.dll` COM 11/32 slot, `hid.dll` 19 simbol + `setupapi.dll` enumerasi HID (`&IG_00..03`), serta fix review `pro` menyeluruh (`5b3dbc0`) & workspace clippy nol warning (`55329d6`). |
| **Penutupan Bug Live Akhir (Pasca-Wave 3)** | `96a6eb0..b90d1a8` | Hotplug gamepad mid-game `WM_DEVICECHANGE`/`WM_INPUT_DEVICE_CHANGE` (`96a6eb0`), koreksi mapping `BTN_NORTH`/`BTN_WEST` (`X`/`Y`) (`f9e61b2`), lazy `xdg_toplevel` (menghapus 3 ghost window taskbar) + ikon asli PE `RT_ICON` via `xdg_toplevel_icon_v1` (`dc48885`), serialisasi `pw_init` PipeWire (`fa89f1c`), 4 ekspor delay-load `setupapi.dll` + 2 ekspor `cfgmgr32.dll` untuk CEF (**Pengumuman** bebas `0xC06D007F`) (`afdf785`), `MemoryLoader`/`LocalLoaderFor` pada `dw_file_get_loader` → `dw_loader_create_stream` (pemetaan GID webfont `zh-cn.ttf` akurat) (`bb919b0`), dan `SPI_GETFONTSMOOTHING*` di `SystemParametersInfoW` (anti-aliasing teks Chromium aktif) (`b90d1a8`). |

---

## 4. Bukti Gerbang Verifikasi Akhir (`HEAD = b90d1a8`)

| Gerbang | Perintah | Hasil Segar |
|---|---|---|
| **Workspace Tests** | `cargo test --workspace -- --test-threads=1` | **518 passed, 0 failed, 1 ignored** (`executable-runner` 36, `linux-host` 216, `portable-executable` 22, `wayland-runner` 143 + 1 + 2, `windows-runtime` 98). |
| **Clippy Nol-Supresi** | `cargo clippy --workspace --all-targets -- -D warnings` | **0 warnings**. |
| **Release Build** | `RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release --workspace` | **PASS** — `win64-runner`: **18M** (berisi simbol `debug = true` sesuai `AGENTS.md` §9), `win64-wayland-runner`: **31M**. |
| **Stabilitas Statis `win64-runner`** | `readelf -d target/release/win64-runner` | **100% statis** (nol bagian dinamis / nol `NEEDED`). |
| **Miri (`portable-executable` & `windows-runtime`)** | Baseline penuh di `5b3dbc0` + verifikasi delta `cargo +nightly miri test -p windows-runtime --lib -- input_fabric xinput_types` di `b90d1a8` | Baseline penuh **120/120 PASS (0 UB)** (`portable-executable` 22/22, `windows-runtime` 98/98); delta satu-satunya sejak `5b3dbc0` (`input_fabric.rs` & `xinput_types.rs`) **5/5 PASS dalam `0.53s` (0 UB)**. |
| **Audit Statis `AGENTS.md`** | Skrip audit atas **114 file `.rs`** & `Cargo.toml` 4 crate inti | Header baris 1 hilang: **0**, `#[allow]`/`#![allow]`: **0**, `.unwrap()`/`.expect()` di 4 crate inti: **0**, `#![no_std]` di 4 crate inti: **4/4**, dependensi inti eksternal di luar `smallvec`: **0**, kata `dolphin`/`shadow` di luar header: **6 baris** (seluruhnya `assert!` negatif pada unit/E2E test). |
| **Uji Live `StarRail.exe` (Round 64)** | `./target/release/win64-wayland-runner run --prefix=/tmp/hsr_live ...` | `PID 1448869` mencapai `vkQueuePresentKHR frame=#7800 (rc=0)`, **0 crash / 0 exception `0xC06D007F`**. Seluruh perbaikan fungsional & visual dikonfirmasi langsung oleh user (*"Sudah oke semua done bro M5 bisa kita putuskan clear semua"*). |

---

## 5. Catatan Minor Non-Blocking (Backlog Opsional Pasca-M5)

1. **Kualitas rasterisasi DirectWrite:** `crates/linux-host/src/truetype.rs` saat ini menggunakan supersampling `4×4` (17 level alpha); dapat ditingkatkan ke `8×8` atau *analytical coverage* jika diinginkan kehalusan sub-piksel lebih tinggi.
2. **Isolasi volume PipeWire per aplikasi:** `pipewire_audio.rs` memakai `media.name = win64-audio-out` bersama; memberi `application.name` per nama `.exe` akan memisahkan state mute WirePlumber antar game.
3. **Sisa folder ledger SDD lama:** `.superpowers/sdd/2026-12-29-chromium-ipc-wave-c/` masih dipertahankan (tidak dihapus otomatis); aman dirapikan bila tidak lagi dibutuhkan.
4. **Minor deferred dari review Wave 3:** `HIDP_STATUS_INCOMPATIBLE_REPORT_ID` (`hid_gamepad.rs`), penanganan pemotongan string (`hid_api.rs`), urutan validasi `cb_size` (`setupapi_hid_api.rs`), batas surrogate/DX3 caps/filter `DI8DEVTYPE_*` (`dinput8_api.rs`), serta satu `Option<bool>` tidak terpakai di `kernel32_wave3a_stubs.rs`.
5. **Konfirmasi regresi audio masuk world pada `fa89f1c`:** Serialisasi `pw_init` dan stream PipeWire sudah aktif pada `HEAD`; pantau bila suatu saat diuji ulang pada sesi world-entry panjang dengan banyak stream paralel.
6. **Status Git Remote:** Branch `main` berada **114 commit** di depan `origin/main` (belum di-push sesuai batasan sesi).

---

## 6. Persetujuan & Tanda Tangan Penutupan Milestone 5 (Sign-Off)

| Peran | Nama | Status | Tanggal | Tanda Tangan |
|---|---|---|---|---|
| Pemilik Proyek / Verifikator Live | `budicuy` | Disetujui secara lisan (*"M5 bisa kita putuskan clear semua"*) | 2026-12-30 | ________________________ |
| Pelaksana Teknis & Verifikator Otomatis | Agent (`b90d1a8`) | Seluruh gerbang otomatis & audit statis lulus | 2026-12-30 | Terverifikasi di `HEAD = b90d1a8` |
