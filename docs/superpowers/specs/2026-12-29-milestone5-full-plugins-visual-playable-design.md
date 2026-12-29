<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Spesifikasi Desain Milestone 5 — Penuntasan Total 39 Plugin HSR (`0 Missing` OS) & Tembus Visual Wayland Hingga Playable

> **Status:** Siap Disetujui User (Pasca Builder Check; Keputusan Terkunci: **Pendekatan 2 → lanjut ke Pendekatan 1**, **Opsi 1A**)  
> **Lokasi Workspace:** `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (terisolasi penuh dari `dolphin-proton`)  
> **Baseline:** Commit `6123ac1` (`main`, Milestone 4 Wave 4C selesai & lulus review `pro`: 977 simbol bernama + 90 ordinal, 268/268 test PASS, 93/93 Miri PASS, Clippy `-D warnings` 0 warning, `win64-runner` statis `1.1M`, `win64-wayland-runner` `2.3M`)  
> **Tanggal:** 2026-12-29  
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

---

## 1. Tujuan & Konteks Empiris (Intent & Why)

Milestone 5 (**M5**) menjawab langsung fakta bahwa pada akhir M4 (`6123ac1`), **Honkai: Star Rail (`StarRail.exe`) belum menampilkan layar game maupun bisa dimainkan**, dan menuntaskannya dalam dua tahap berurutan sesuai keputusan user (**Pendekatan 2 → Pendekatan 1**):

1. **Tahap 1 (Pendekatan 2 — Penuntasan Lantai Simbol Penuh):** Menutup **seluruh simbol OS yang hilang pada semua 39 plugin DLL HSR + `StarRail.exe` + `ZFGameBrowser.exe`** sehingga tidak ada satu pun plugin yang bisa memicu trap `RC=127` (`[MISSING]`) di tengah boot maupun saat layar login/WebView dibuka.
2. **Tahap 2 (Pendekatan 1 — Tembus Visual Wayland & Playable Live):** Setelah lantai simbol terkunci `0 missing` OS, memfokuskan eksekusi pada perbaikan perilaku runtime nyata hingga `StarRail.exe` menampilkan frame DX11 di jendela Wayland, melewati `mhypbase.dll` / `HoYoKProtect`, membuka layar judul & login (native maupun WebView bila dibutuhkan), dan masuk ke dunia game playable dengan audio PipeWire serta input keyboard/mouse/XInput.

### Fakta Empiris dari Baseline `6123ac1` & Spike Diagnostik 20 Detik

| Observasi | Hasil Pengukuran Nyata | Implikasi Desain M5 |
|---|---|---|
| Penyebab hang 60s di M4 Wave 4C | `user32_enum_display_settings_w` di `crates/wayland-runner/src/user32_api.rs` mengabaikan `mode_num` dan selalu mengembalikan `1` (`TRUE`). Unity memanggil `GetMonitorInfoW` + `EnumDisplaySettingsW` **13,6 juta kali dalam 15 detik** (27,3 juta baris log). | Perbaikan `EnumDisplaySettingsW` (kembalikan `0` untuk `mode_num > 0` selain `ENUM_CURRENT_SETTINGS` / `ENUM_REGISTRY_SETTINGS`) menjadi gerbang pertama Wave 5C. |
| Hasil spike setelah loop `EnumDisplaySettingsW` dibuka | `StarRail.exe` langsung membuat device **DX11.0** DXVK (`NVIDIA GeForce GTX 1660 SUPER`, `DXGI: MakeWindowAssociation`), masuk **Scene 0 Unity (`UnloadTime: 1.54 ms`)**, lalu memuat `InControlNative.dll` dan keluar `RC=127` tepat pada `[MISSING] DINPUT8.dll!DirectInput8Create`. | Membuktikan DXVK & Unity engine sudah siap masuk scene pertama begitu lantai simbol plugin ditutup. |
| Audit statis seluruh 39 DLL di `/mnt/SSD_Data/GAME/HSR/StarRail_Data/Plugins/x86_64/` + `StarRail.exe` + `ZFGameBrowser.exe` | **23 DLL sudah `0` missing OS** (`APM4webCrashR.exe` & `crashreport.exe` juga `0 missing`). Sisa simbol hilang (di luar 72 impor antar-DLL game/DXVK yang memang ada di disk: `zf_cef.dll` 55, `chrome_elf.dll` 13, `dxgi.dll` 2, `d3d11.dll` 1, `UnityPlayer.dll` 1): **96 simbol Win32 OS** (35 plugin non-CEF), **484 simbol Win32 OS tambahan** (kelompok Chromium/CEF: `zf_cef.dll`, `ZFEmbedWeb.dll`, `ZFProxyWeb.dll`, `ZFGameBrowser.exe`, `chrome_elf.dll`) = **580 simbol Win32 OS unik** (**560 bernama + 20 ordinal**: `oleaut32.dll` ×13, `shell32.dll` ×3, `shlwapi.dll` ×2, `uxtheme.dll` ×1, `winspool.drv` ×1), ditambah **196 simbol MSVC/UCRT** (`api-ms-win-crt-*` 57, `vcruntime140.dll` 15, `msvcp140.dll` 118, `concrt140.dll` 6 — hanya diimpor oleh `mailbox.dll`, `MTBenchmark_Windows.dll`, `abci.dll`). | Dipecah bersih menjadi **Wave 5A** (96 OS non-CEF + 196 MSVC/UCRT via Opsi 1A) dan **Wave 5B** (484 OS CEF/Chromium termasuk 20 ordinal) agar setiap wave terverifikasi dan mudah direview sebelum **Wave 5C** (visual & playable live). |

---

## 2. Target (Goals), Non-Goals, dan Anti-Goals

### Target Milestone 5 (Goals)
1. **Gerbang `0 Missing` OS pada Seluruh 39 Plugin DLL HSR + `StarRail.exe` + `ZFGameBrowser.exe` (`Wave 5A` & `Wave 5B`):**
   - **Sumber manifes otoritatif:** Output `win64-runner inspect` terhadap `/mnt/SSD_Data/GAME/HSR/StarRail_Data/Plugins/x86_64/*.dll` (39 DLL) + `ZFGameBrowser.exe` + `/mnt/SSD_Data/GAME/HSR/StarRail.exe` (dengan total **580 simbol Win32 OS unik = 560 bernama + 20 ordinal**, plus `advapi32.dll!EventSetInformation`), sehingga gerbang E2E melaporkan **0 simbol OS hilang** (hanya 72 simbol antar-DLL game/DXVK yang berada di disk: `zf_cef.dll`, `chrome_elf.dll`, `UnityPlayer.dll`, `dxgi.dll`, `d3d11.dll`).
   - **Opsi 1A (Keputusan User) + ketetapan implementer untuk 196 simbol MSVC/UCRT:**
     - Forwarding `api-ms-win-crt-*` → `msvcrt.dll` di `SymbolRegistry::canonicalize_library_name` & `ModuleLoader`, serta melengkapi 57 simbol UCRT yang dibutuhkan di `msvcrt.dll` (`__acrt_iob_func`, `__stdio_common_vfprintf`, `_initialize_onexit_table`, `_execute_onexit_table`, `_initterm_e`, `_cexit`, `_seh_filter_dll`, `_configure_narrow_argv`, `_initialize_narrow_environment`, dll.).
     - Menambahkan kebijakan **`BuiltinPriority::FallbackAfterDisk`** di `windows-runtime` (`module_table.rs`), `BuiltinRegistration` (`image_loader.rs`), dan 3 titik pencarian builtin di `ModuleLoader` (`module_loader.rs`), lalu mendaftarkan **`vcruntime140.dll` (15 simbol nyata), `msvcp140.dll` (118 simbol C++ STL mangled *traced stub*), dan `concrt140.dll` (6 simbol *traced stub*)** seluruhnya dengan prioritas **`FallbackAfterDisk`** *(Ketetapan Implementer pasca Builder Check: `vcruntime140.dll` ikut `FallbackAfterDisk` agar jika user menempatkan paket VC++ Redist nyata di `drive_c/windows/system32/`, ketiganya termuat serasi tanpa bentrok; verifikasi Wave 5A cukup memakai fixture PE64 DLL sintetis tanpa mensyaratkan redistributable Microsoft berhak cipta maupun dependensi transitif seperti `vcruntime140_1.dll`, kecuali terbukti dibutuhkan di Wave 5C)*.
   - **Ketetapan implementer untuk `wininet.dll` (12 simbol), `secur32.dll` (15 simbol), & 20 ordinal Wave 5B:** Di Wave 5A/5B, `wininet.dll` (12 simbol dari `MiHoYoSDKUploader`/`zf_cef`), `secur32.dll` (15 simbol SSPI/LSA dari `telemetry`/`zf_cef`), dan seluruh 20 impor ordinal Wave 5B (`oleaut32` ×13, `shell32` ×3, `shlwapi` ×2, `uxtheme` ×1, `winspool.drv` ×1) dimulai sebagai ***traced stub* aman** (tanpa merombak internal `winhttp_api.rs` lebih awal) dan hanya dipromosikan ke implementasi HTTP streaming / SSPI nyata jika trace live Wave 5C membuktikan jalur judul/login `StarRail.exe` benar-benar memanggil dan membutuhkannya.
   - `dinput8.dll!DirectInput8Create` (pada `InControlNative.dll`) mengembalikan `E_NOINTERFACE` (`0x8000_4002`) dan menolkan `*ppvOut` sehingga `InControlNative` tidak trap `RC=127` dan langsung fallback bersih ke XInput host kita (`xinput1_4.dll`).
2. **Tembus Visual DX11 Wayland, `mhypbase.dll`, Layar Judul/Login, & Playable Loop (`Wave 5C`):**
   - **Konfigurasi uji standar Wave 5C (flag generik opt-in konsisten dengan M4):** `./target/release/win64-wayland-runner run --driver-mode=safe --drive=D=/mnt/SSD_Data/GAME/HSR --trace-loader` dengan env `WIN64_PREFIX`, `WIN64_PARENT_PROCESS=steam.exe`, `BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`, dan DXVK v3.2.1 (`dxgi.dll`/`d3d11.dll`) di `drive_c/windows/system32/`. Koneksi HTTPS outbound ke server game/login diizinkan saat uji live; verifikasi otomatis berhenti pada presentasi frame DX11 + `mhypbase.dll` + layar judul/login, sedangkan login kredensial & sesi bermain diverifikasi interaktif bersama user (tanpa menyimpan/mengotomatisasi kredensial).
   - Perbaikan `user32_enum_display_settings_w` (`mode_num == 0 | ENUM_CURRENT_SETTINGS | ENUM_REGISTRY_SETTINGS` → `1`, lainnya → `0`).
   - Promosi stub panas yang sudah terlihat berulang di trace live (`advapi32.dll!OpenProcessToken`, `GetTokenInformation`, `CryptAcquireContextW` + `CryptCreateHash`/`CryptHashData`/`CryptGetHashParam` minimal di atas `CryptoProvider` bila dipanggil di jalur login/startup).
   - Verifikasi visual **jendela Wayland DX11 `StarRail.exe` benar-benar menggambar frame nyata** (presentasi swapchain DXVK `vkQueuePresentKHR` non-nol dan/atau capture visual) serta pengamatan langsung terhadap `mhypbase.dll` (`[SCM]`/`[DEVIO]`).
   - **Aturan batas tegas `mhypbase.dll` / `HoYoKProtect.sys` (meneruskan Keputusan 1A M4 secara eksplisit):** Wave 5C menjalankan `DriverMode::Safe` lebih dulu dan menyelaraskan respons `[SCM]`/`[DEVIO]` sesuai trace empiris. Apabila bukti live/server mewajibkan eksekusi kode `.sys` nyata, eskalasi ke `DriverMode::Host` in-process (pemuatan PE `.sys` level-API di `linux-host` dengan subset minimal `ntoskrnl.exe`/`hal.dll`/`wdfldr.sys`) hanya dilakukan jika `.sys` **tidak** menuntut pergantian `TEB↔KPCR` pada register `GS`, emulasi instruksi privileged via `SIGILL`, atau sintesis struktur kernel internal (`KTHREAD`/`KPROCESS`/`MDL`/`DPC`/`ExEventObjectType`). Jika salah satu batas keras tersebut (atau sandbox multi-process Chromium penuh) terbukti wajib, Wave 5C berhenti dengan laporan bloker terstruktur.
   - Penuntasan minor penting dari Wave 4C (serialisasi `ACTIVE_RUNTIME_TEST_LOCK` di seluruh test `make_test_state*()`, fixed-width `u64` pada `MapViewOfFileEx`/`HeapCompact`, format modifier `%08x`/`%ld`/`%p` di `wvsprintfA`).
   - **Kriteria Lulus M5:** (1) `0 missing` OS terverifikasi E2E pada seluruh 39 plugin DLL HSR + `StarRail.exe` + `ZFGameBrowser.exe`; (2) `StarRail.exe` mempresentasikan frame DX11 nyata pada jendela Wayland; (3) melewati inisialisasi `mhypbase.dll` dan mencapai layar judul / login (serta masuk dunia game playable saat verifikasi interaktif user, atau mencatat batas keras 1A/CEF secara faktual bila terpicu).

### Non-Goals
- Menulis ulang seluruh mesin browser Chromium/Blink/V8 di Rust, atau mengimplementasikan fitur Windows desktop penuh yang tidak disentuh game (printer spooler fisik `winspool.drv`, UI Automation screen reader `uiautomationcore.dll`, database ESE nyata `esent.dll`, smartcard/CredUI GUI). Simbol-simbol dingin tersebut dilayani sebagai *traced stub* aman (mencetak `[STUB]` sekali saat pertama dipanggil, dan hanya dipromosikan ke implementasi nyata bila terbukti memblokir jalur hidup `StarRail.exe` di Wave 5C).
- Anti-cheat kernel ring-0 Linux asli, DX12 (`vkd3d-proton`), X11/XWayland, Fsync/Esync, WoW64 32-bit.

### Anti-Goals
- Meniru arsitektur multi-daemon Wine (`wineserver`, `services.exe`, `winedevice.exe`) atau memodifikasi/menyalin kode dari repositori saudara `dolphin-proton`.
- Hardcode logika berdasarkan nama game (`"StarRail.exe"`, `"HoYoKProtect"`, dsb.); seluruh flag tetap generik.
- Memasukkan `std`, `libc`, `libssl`, `libcrypto`, `libwayland`, `libvulkan`, atau `libpipewire` ke 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`).
- Melanggar `AGENTS.md`: dilarang `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, `dead_code`, kata `dolphin`/`shadow` di luar header baris 1 `// Copyright (c) budicuy by dolphin developer 2026`, atau meng-commit biner berhak cipta ke git.

---

## 3. Pendekatan yang Dipertimbangkan (Approaches)

| Pendekatan | Cara Kerja | Trade-off | Status |
|---|---|---|---|
| **Pendekatan 2 → lanjut ke Pendekatan 1 (Dipilih User) + Opsi 1A** | **Wave 5A & 5B** menutup 100% lantai simbol OS seluruh 39 plugin DLL HSR + `ZFGameBrowser.exe` (96 non-CEF + 484 CEF + UCRT/VCRuntime + `FallbackAfterDisk` untuk `msvcp140`/`concrt140`). Setelah nol risiko trap `RC=127`, **Wave 5C** menjalankan iterasi visual & perilaku live `StarRail.exe` menuju jendela DX11 Wayland, `mhypbase.dll`, login, dan gameplay. | Menghilangkan seluruh kejutan `RC=127` di tengah boot/menu/WebView untuk selamanya; biaya penambahan ~580 simbol terkendali karena dikelompokkan bersih ke file-file modular (path aktif nyata + path dingin `define_traced_stub!`), tetap 100% `#![no_std]` + Miri + nol `dead_code`. | **Dipilih (keputusan user)** |
| **Pendekatan 1 murni (Game-Driven tanpa tutup CEF)** | Langsung perbaiki `EnumDisplaySettingsW` + 5 simbol `InControlNative`, lalu tambah simbol satu per satu saat live crash. | Cepat melihat frame pertama, tetapi berisiko berulang kali berhenti dengan `RC=127` setiap kali scene baru / menu login / `ZFGameBrowser` memuat DLL lain. | **Digabung sebagai tahap ke-2 (Wave 5C)** |
| **Pendekatan 2 murni (termasuk implementasi C++ STL penuh `msvcp140.dll`)** | Menulis ulang 118 simbol C++ STL mangled `msvcp140.dll` & `concrt140.dll` secara manual. | Risiko tinggi & biaya besar hanya untuk `abci.dll`; Opsi 1A (`FallbackAfterDisk`) jauh lebih bersih dan tetap mencapai `0 missing` statis. | **Ditolak (diganti Opsi 1A)** |

---

## 4. Batasan Arsitektur & Desain Komponen

### 4.1 Kemurnian Crate & Peta Modul Baru

```text
crates/
├── windows-runtime/       # #![no_std], Miri-verified:
│                          #   - module_table.rs: tambah `BuiltinPriority::FallbackAfterDisk`
│                          #   - symbol_registry.rs: forwarding `api-ms-win-crt-*` -> `msvcrt.dll`,
│                          #     `SymbolId::WaveFiveA(u16)`, `SymbolId::WaveFiveB(u16)`, `SymbolId::WaveFiveBOrdinal(u16)`,
│                          #     `SymbolRegistry::wave_five_a()` & `SymbolRegistry::wave_five_b()`
│                          #   - wave5a_symbols.rs: 96 OS non-CEF + 57 UCRT + 15 vcruntime140 + 124 msvcp140/concrt140 + EventSetInformation
│                          #   - wave5b_symbols.rs: 484 simbol Win32 OS kelompok Chromium/CEF (464 bernama + 20 ordinal)
├── linux-host/            # #![no_std], nol libc/OpenSSL/grafis:
│                          #   - module_loader.rs: hormati `BuiltinPriority::FallbackAfterDisk` (cari disk dulu sebelum builtin fallback)
│                          #     + forwarding `api-ms-win-crt-*` -> `msvcrt.dll`
│                          #   - crt_wave5a.rs: 57 simbol UCRT di `msvcrt.dll`, 15 simbol `vcruntime140.dll` (`FallbackAfterDisk`),
│                          #     dan fallback traced stubs `msvcp140.dll` (118) & `concrt140.dll` (6)
│                          #   - os_wave5a.rs: simbol OS Wave 5A (`dinput8`, `secur32` stub, `userenv`, `wininet` stub, `kernel32`/`shlwapi`/`dbghelp`/`ws2_32`/`crypt32`/`bcrypt` tambahan)
│                          #   - cef_stubs_wave5b.rs: modul tipis & perluasan OS non-grafis Wave 5B (`esent`, `cfgmgr32`, `ncrypt`, `winspool.drv` +1 ord,
│                          #     `uiautomationcore`, `dwmapi`, `uxtheme` +1 ord, `netapi32`, `oleacc`, `wevtapi`, `wtsapi32`, `comdlg32`, `usp10`,
│                          #     `cryptui`, `dhcpcsvc`, `dxva2`, `comctl32`, `credui`, `d3d9`, `dwrite`, `urlmon`, + sisa `kernel32`/`shell32` +3 ord/`shlwapi` +2 ord/`winmm`/`crypt32`/`iphlpapi`/`imm32`/`hid`/`propsys`/`psapi`/`advapi32`)
├── executable-runner/     # #![no_std], #![no_main], statis: ganti `inspect` ke `SymbolRegistry::wave_five_b()`
└── wayland-runner/        # std + dlopen:
                           #   - user32_api.rs: fix `EnumDisplaySettingsW` (`mode_num`), tambah simbol `user32.dll` Wave 5A (`SendInput`, `LoadCursorW`, `PostMessageW`, `GetQueueStatus`, `MsgWaitForMultipleObjectsEx`, `SetProcessDPIAware`) & Wave 5B (129 simbol `user32` CEF), serta perbaikan modifier `wvsprintfA`
                           #   - gdi32_api.rs: tambah 97 simbol `gdi32.dll` Wave 5B (font/bitmap/DC/region untuk CEF)
                           #   - ole_com_api.rs: tambah 2 `ole32` + 13 `oleaut32` ordinal Wave 5A/5B
                           #   - main.rs: ganti `inspect` ke `SymbolRegistry::wave_five_b()` (promosi `wininet_api.rs` hanya bila Wave 5C membutuhkan HTTP streaming nyata)
```

### 4.2 Peta Handle Modul Builtin Baru (Melanjutkan `0x0001..0x0022`)

- **Wave 5A (`0x0023..0x0029`):**
  - `0x0023`: `dinput8.dll` (`OverrideDisk`)
  - `0x0024`: `secur32.dll` (`OverrideDisk`, traced stubs di 5A)
  - `0x0025`: `userenv.dll` (`OverrideDisk`)
  - `0x0026`: `wininet.dll` (`OverrideDisk`, 12 traced stubs di `linux-host` pada 5A; dapat di-override `wayland-runner` bila 5C butuh HTTP nyata)
  - `0x0027`: `vcruntime140.dll` (**`FallbackAfterDisk`**)
  - `0x0028`: `msvcp140.dll` (**`FallbackAfterDisk`**)
  - `0x0029`: `concrt140.dll` (**`FallbackAfterDisk`**)
- **Wave 5B (`0x002A..0x003F`):** `esent.dll`, `cfgmgr32.dll`, `ncrypt.dll`, `winspool.drv`, `uiautomationcore.dll`, `dwmapi.dll`, `uxtheme.dll`, `netapi32.dll`, `oleacc.dll`, `wevtapi.dll`, `wtsapi32.dll`, `comdlg32.dll`, `usp10.dll`, `cryptui.dll`, `dhcpcsvc.dll`, `dxva2.dll`, `comctl32.dll`, `credui.dll`, `d3d9.dll`, `dwrite.dll`, `urlmon.dll` (21 modul tipis).

### 4.3 Perilaku Penting yang Harus Benar (Bukan Sekadar Stub)

1. **`BuiltinPriority::FallbackAfterDisk` (`module_table.rs` + `module_loader.rs`):**
   - Pada `ModuleLoader::load_library_internal`: jika modul cocok dengan entri `BuiltinPriority::OverrideDisk`, langsung kembalikan builtin (mencegah decoy seperti `vulkan-1.dll` di folder game). Jika `BuiltinPriority::FallbackAfterDisk`, cari dulu di direktori exe & `C:\windows\system32\`; bila file ada di disk, muat PE disk tersebut; bila tidak ada, baru gunakan builtin host.
2. **`EnumDisplaySettingsW` (`user32_api.rs`):**
   - `ENUM_CURRENT_SETTINGS` (`0xFFFF_FFFF`), `ENUM_REGISTRY_SETTINGS` (`0xFFFF_FFFE`), atau `mode_num == 0` → isi `DEVMODEW` dengan resolusi aktif Wayland (`output_dimensions`) dan kembalikan `1`.
   - `mode_num >= 1` lainnya → kembalikan `0` (`FALSE`) agar loop enumerasi mode display Unity berhenti setelah mode 0.
3. **`InControlNative` & `dinput8.dll`:**
   - `DirectInput8Create` mengembalikan `E_NOINTERFACE` (`0x8000_4002`) dan menolkan `*ppvOut` sehingga `InControlNative` melewati DirectInput secara bersih dan memakai `XInputInterface64.dll` → `xinput1_4.dll` host kita.
   - `SetThreadExecutionState` menyimpan & mengembalikan state sebelumnya (`ES_CONTINUOUS = 0x8000_0000` default).
   - `LoadCursorW` mengembalikan handle kursor sintetis non-nol (`0x0001_0001`).
   - `PostMessageW` mendorong pesan ke `MessageQueue` `user32_api.rs`; `GetQueueStatus` melaporkan flag `QS_POSTMESSAGE` / `QS_INPUT` sesuai isi antrean.
4. **`OpenProcessToken` / `GetTokenInformation` & `CryptAcquireContextW` (Wave 5C):**
   - `OpenProcessToken` mengembalikan `1` dan menulis handle token sintetis bertag (terisolasi dari `HandleTable`, ditutup aman oleh `CloseHandle`), dan `GetTokenInformation` melayani `TokenElevation` (`20` → `0` non-elevated) & `TokenUser` (`1` → SID pengguna lokal sintetis) agar loop probing token Unity/SDK tidak terus-menerus gagal.
   - `CryptAcquireContextA/W` + `CryptCreateHash` + `CryptHashData` + `CryptGetHashParam` + `CryptDestroyHash` + `CryptReleaseContext` menggunakan `CryptoProvider` OpenSSL yang sudah ada di M4 untuk `CALG_SHA_256`/`CALG_SHA1`/`CALG_MD5` jika terpanggil di jalur startup/login.
5. **Validasi `vulkan-1.dll` pada `Plugins/x86_64/vulkan-1.dll`:**
   - File `Plugins/x86_64/vulkan-1.dll` adalah DLL loader Vulkan bawaan game yang *tidak* boleh dimuat karena `vulkan-1.dll` milik kita berprioritas `OverrideDisk`. Pada gerbang `0 missing` statis Wave 5A/5B, 11 simbol yang diimpor oleh `Plugins/x86_64/vulkan-1.dll` sendiri juga ikut diaudit (atau dieksplisitkan: impor OS-nya seperti `cfgmgr32`/`dxgi` ditutup bersama 580 simbol OS).

---

## 5. Pecahan Wave Eksekusi Milestone 5

| Wave | Fokus Utama | Gerbang Kelulusan (Verification Gate) |
|---|---|---|
| **Wave 5A** | **Penuntasan 35 Plugin Non-CEF (`96` OS + `196` MSVC/UCRT via Opsi 1A) + `FallbackAfterDisk`:** Forwarding `api-ms-win-crt-*` → `msvcrt.dll`, `vcruntime140.dll`, `msvcp140.dll`/`concrt140.dll` (`FallbackAfterDisk`), `dinput8.dll`, `secur32.dll`, `userenv.dll`, `wininet.dll`, `EventSetInformation` di `SymbolRegistry`, serta seluruh sisa simbol `InControlNative`/`NamedPipeClient`/`NVUnityPlugin`/`mailbox`/`MiHoYoSDKUploader`/`telemetry`/`MTBenchmark_Windows`/`abci`. | Fixture PE64 Wave 5A (`DirectInput8Create`, `SetThreadExecutionState`, `api-ms-win-crt-*`, `vcruntime140`, `FallbackAfterDisk`, `wininet`) PASS + **`0 missing` OS pada seluruh 35 plugin non-CEF + `StarRail.exe`** + Miri 100% PASS + Clippy 0 warning. |
| **Wave 5B** | **Penuntasan Kelompok Chromium/CEF (`484` Simbol Win32 OS = `464` Bernama + `20` Ordinal):** Melengkapi sisa simbol `user32` (129), `gdi32` (97), `kernel32` (~80), `shell32` (22 + 3 ordinal), `shlwapi` (+2 ordinal), `winmm` (20), `crypt32` (19), `oleaut32` (13 ordinal), `ws2_32` (~9), serta 21 modul tipis Windows (`esent`, `cfgmgr32`, `ncrypt`, `winspool.drv` +1 ordinal, `uiautomationcore`, `dwmapi`, `uxtheme` +1 ordinal, `netapi32`, `oleacc`, `wevtapi`, `wtsapi32`, `comdlg32`, `usp10`, `cryptui`, `dhcpcsvc`, `dxva2`, `comctl32`, `credui`, `d3d9`, `dwrite`, `urlmon`). | Fixture PE64 Wave 5B (resolusi & pemanggilan aman modul-modul CEF + ordinal) PASS + **`0 missing` OS terverifikasi E2E pada SELURUH 39 plugin DLL HSR + `StarRail.exe` + `ZFGameBrowser.exe`** + Miri 100% PASS + Clippy 0 warning + `win64-runner` tetap 100% statis. |
| **Wave 5C** | **Eksekusi Pendekatan 1 — Visual Wayland DX11, `mhypbase.dll`, Layar Judul/Login, & Playable Gate:** Perbaikan `EnumDisplaySettingsW`, promosi `OpenProcessToken`/`GetTokenInformation`/`CryptAcquireContextW`, pembersihan minor penting Wave 4C (`ACTIVE_RUNTIME_TEST_LOCK`, fixed-width `u64`, `wvsprintfA` modifier), lalu uji live bertahap `StarRail.exe` (15s → 60s → sesi visual) hingga **frame DX11 tampil nyata di Wayland**, `mhypbase.dll` lolos, dan mencapai layar judul / login / gameplay (dengan dokumentasi jujur bila muncul batas baru 1A atau multi-process CEF). | Uji live `StarRail.exe` membuktikan **presentasi frame DX11 nyata di jendela Wayland** (bukan hang loop, bukan `RC=127`), jejak empiris `mhypbase.dll` (`[SCM]`/`[DEVIO]`) dan layar judul/login terekam, 100% test workspace + Miri + Clippy + audit `AGENTS.md` PASS. |

---

## 6. Keputusan yang Diserahkan kepada Builder (Builder Calls)

- Pemecahan sub-file internal di `linux-host` dan `wayland-runner` agar tiap file tetap mudah dibaca dan direview (misalnya memecah `user32` 130 simbol & `gdi32` 98 simbol Wave 5B ke modul pendamping `user32_wave5b.rs` / `gdi32_wave5b.rs`).
- Pembagian detail antara fungsi implementasi nyata vs `define_traced_stub!` pada 484 simbol Wave 5B, selama seluruh fungsi hot-path window/message/cursor/display/sync/file/CRT/crypto memakai implementasi nyata dan seluruh fungsi dingin memakai *traced stub* dengan nilai kembalian kegagalan aman sesuai konvensi Win32 (`0` / `E_NOTIMPL` / `ERROR_CALL_NOT_IMPLEMENTED`).
- Cara verifikasi frame DX11 Wayland di Wave 5C (penghitung `vkQueuePresentKHR` + metadata dimensi swapchain di log `--trace-module=dxgi,d3d11,vulkan-1` dan/atau screenshot desktop Wayland bila compositor menyediakan tool capture).
- Urutan pembersihan minor deferred dari Wave 4C di dalam Wave 5C (memprioritaskan serialisasi `ACTIVE_RUNTIME_TEST_LOCK`, fixed-width `u64` pada `MapViewOfFileEx`/`HeapCompact`, dan format modifier `wvsprintfA`).
