<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Spesifikasi Desain Milestone 4 — Menjalankan Honkai: Star Rail Hingga Playable & Penanganan `HoYoKProtect.sys`

> **Status:** Disetujui & Dikunci (Keputusan Terkunci: **Opsi A**, **Pendekatan 1**, **1A**, **2A** + 3 ketetapan implementer pasca Builder Check)
> **Lokasi Workspace:** `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (terisolasi penuh dari `dolphin-proton`)
> **Baseline:** Commit `36dffdc` (`main`, Milestone 3 Wave 3C selesai & lulus review: 888 simbol bernama + 78 ordinal, 227/227 test PASS, 81/81 Miri PASS, Clippy `-D warnings` 0 warning, `win64-runner` statis `918K`, `win64-wayland-runner` `2.2M`)
> **Tanggal:** 2026-12-29
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

---

## 1. Tujuan & Konteks Empiris (Intent & Why)

Milestone 4 (**M4**) bertujuan menyelesaikan kesenjangan terakhir dari posisi Milestone 3 (`36dffdc`) agar **Honkai: Star Rail (`StarRail.exe`, Unity DX11)** benar-benar dapat **boot, melewati verifikasi `mhypbase.dll` / `HoYoKProtect.sys`, login, dan dimainkan (playable) di atas Wayland + DXVK + PipeWire + XInput** layaknya di Wine — dengan tetap mempertahankan arsitektur pure-Rust kita sendiri tanpa meniru arsitektur multi-daemon Wine (`services.exe`, `winedevice.exe`, `rpcss.exe`).

Fakta empiris hasil pengukuran langsung pada baseline `36dffdc` terhadap `/mnt/SSD_Data/GAME/HSR/` dan acuan perilaku `dolphin-proton` (hanya referensi perilaku, nol modifikasi/penyalinan kode):

| Komponen / Pengamatan | Status Empiris di `36dffdc` | Implikasi Desain M4 |
|---|---|---|
| Boot live `StarRail.exe` | Lolos CRT `StarRail.exe`, memuat `UnityPlayer.dll` (39,8 MB), mengeksekusi **5.123 panggilan Win64**, lalu berhenti di `unityplayer.dll+0x1ada129` (`int $0x29`, `__fastfail(7)`) tepat setelah `LoadLibraryW(advapi32.dll)` → `GetProcAddress -> 0x0` | Wave 4A wajib menambah diagnostik argumen `LoadLibrary*`/`GetProcAddress` yang gagal dan menembus `UnityPlayer.dll` `DllMain` → `UnityMain` → DX11 Wayland |
| 4 biner inti + plugin audio/controller | `UnityPlayer.dll` (`602/0`), `GameAssembly.dll` (`320/0`, ukuran 554 MB), `AkSoundEngine.dll` (`114/0`), `XInputInterface64.dll` (`66/0`), `StarRail.exe` (`73/1` hanya `UnityMain`), `mhypbase.dll` (`448/1` hanya `CreateDXGIFactory`) | 0 simbol OS yang hilang pada 6 biner inti; tantangan utama di sini adalah kompatibilitas perilaku runtime & pemetaan image besar `554 MB` |
| `HoYoKProtect.sys` & `mhypbase.dll` | `HoYoKProtect.sys` (3,9 MB) mengimpor **184 simbol** (`179 ntoskrnl.exe`, `4 WDFLDR.SYS`, `1 HAL.DLL`). Di `/mnt/SSD_Data/GAME/HSR/driverError.log` dari run Wine/`dolphin-proton` tercatat `initDriver Failed: Error [4,643,0]`, namun HSR tetap playable dengan 3 rule opt-in (`steam.exe` parent, `BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`). `mhypbase.dll` mengimpor 9 fungsi SCM (`OpenSCManagerW`..`StartServiceW`) + `CreateFileW` + `DeviceIoControl` | Virtual SCM + `DeviceNamespace` in-process pure Rust sebagai fondasi utama; eskalasi ke Embedded Kernel-API Host `.sys` dilakukan di Wave 4B **hanya jika** bukti live/server memaksa eksekusi `DriverEntry`/`IRP` nyata |
| 4 SDK Login & Jaringan (`AccountPlatNative`, `HYPass`, `HoYoNetworkSDK`, `HoYoSDKNetworkFallback`) | Hanya **48 simbol OS unik** hilang (`kernel32` 20 termasuk IOCP, `wldap32` 12 ordinal, `advapi32` 9 CryptoAPI/Reg, `bcrypt` 7 hashing) + 2 simbol DXVK | Sangat ramping untuk dituntaskan penuh di Wave 4C agar login native email/password + sesi server berjalan penuh |
| Plugin Gameplay (`cri_ware_unity`, `cri_mana_vpx`, `kcp`, `xlua`, `xluau`, `GfxPluginHoYoChannel`, `HoYoChannel`, `Astrolabe`, `d3dcompiler_47`) | `kcp` (`69/0`) & `GfxPluginHoYoChannel` (`83/0`) sudah 0 missing; sisanya menyumbang ~55 simbol OS unik tambahan (Threadpool/TimerQueue, `bcrypt` symmetric key, `WinHttpCrackUrl`, `avrt`, `psapi`, `rpcrt4`, `propsys`, `mfplat`) | Ditutup di Wave 4C agar pemutaran cutscene CRI, Lua gameplay, shader, dan loop game tidak crash |
| WebView Chromium (`ZFGameBrowser.exe`, `ZFEmbedWeb.dll`, `zf_cef.dll`) | `zf_cef.dll` (161 MB) memiliki **575 simbol missing** (`cryptui`, `wininet`, `urlmon`, `esent`, `credui`, `dhcpcsvc`, `wevtapi`, dsb.) | **Ditunda ke M5 (keputusan user Opsi A)** selama login native email/password dapat menembus ke dalam game; jika captcha/login server memaksa `ZFGameBrowser.exe`, evaluasi batas minimum atau pisah ke M5 |

---

## 2. Target (Goals), Non-Goals, dan Anti-Goals

### Target Milestone 4 (Goals — Opsi A + Pendekatan 1)
1. **Tembus Boot Inti Hingga Presentasi Frame DX11 Wayland (`Wave 4A`):**
   - Menambahkan diagnostik kegagalan loader (`--trace-loader` / log argumen `LoadLibrary*` & `GetProcAddress` yang gagal + nama modul yang dicari) untuk mengakhiri tebak-tebakan saat debugging biner besar.
   - Menambahkan forwarding `api-ms-win-*` / `ext-ms-win-*` / `kernelbase.dll` (memetakan ke `kernel32.dll`/`user32.dll`/`advapi32.dll` yang sesuai) serta menutup penyebab `__fastfail(7)` di `unityplayer.dll+0x1ada129`.
   - Memastikan pemuatan & relokasi `GameAssembly.dll` (554 MB) berjalan aman tanpa overflow integer `u32`/kehabisan ruang alamat, dan `StarRail.exe` → `UnityPlayer.dll` → `dxgi.dll`/`d3d11.dll` DXVK mempresentasikan frame nyata ke jendela Wayland.
2. **Virtual SCM Pure Rust, `DeviceNamespace`, & Penyelesaian `HoYoKProtect.sys` (`Wave 4B`):**
   - Membangun **Virtual SCM (`ServiceTable`)** dan **Virtual Device Router (`DeviceNamespace`)** murni `#![no_std]` (Miri-verified) di `windows-runtime` + `linux-host`, tanpa meniru proses daemon `services.exe`/`winedevice.exe` milik Wine.
   - Menghubungkan 9 fungsi SCM di `advapi32.dll` (`OpenSCManagerW`, `OpenServiceW`, `CreateServiceW`, `StartServiceW`, `ControlService`, `DeleteService`, `ChangeServiceConfigW`, `QueryServiceStatus`, `QueryServiceStatusEx`, `EnumServicesStatusExW`, `CloseServiceHandle`) serta `CreateFileW("\\.\*")` + `DeviceIoControl` + `CloseHandle` ke `ServiceTable` dan `DeviceNamespace` dengan logging terstruktur `[SCM]` / `[DEVIO]`.
   - Menjalankan jalur **Dual-Mode Opt-In Generik (`--driver-mode=safe|host` / `WIN64_DRIVER_MODE`)**:
     - **`safe` (default):** siklus SCM penuh + `DeviceNamespace` terkontrol + 3 rule opt-in generik (`--emulate-parent-process`, `--block-first-net-req`, `--stub-wintrust`). *(Keputusan Implementer: tidak menambah flag CLI/env lain di luar `--driver-mode=safe|host`; default menjalankan siklus Virtual SCM `CreateServiceW`→`StartServiceW`→`QueryServiceStatus[Ex]` = `Running`, dan jika trace live 4A menunjukkan `mhypbase.dll` lebih stabil dengan kegagalan terkontrol di `StartServiceW`/`DeviceIoControl` seperti `driverError.log` di Wine, respons di dalam mode `safe` diselaraskan ke trace tersebut.)*
     - **`host` (jalur eskalasi berbasis bukti live 4B — keputusan user 1A):** jika bukti live `mhypbase.dll` atau server HSR ternyata mewajibkan eksekusi kode `HoYoKProtect.sys`, aktifkan **Embedded Kernel-API Host** in-process di `linux-host` untuk memuat PE `.sys` via `ModuleLoader`, menyediakan subset simbol `ntoskrnl.exe`/`hal.dll`/`wdfldr.sys` level-API yang benar-benar terpanggil, mengeksekusi `DriverEntry`, dan merutekan `DeviceIoControl` menjadi `IRP_MJ_DEVICE_CONTROL`. **Batas tegas 1A:** apabila bukti live menunjukkan `HoYoKProtect.sys` menuntut pergantian `TEB↔KPCR` pada register `GS`, emulasi instruksi privileged via `SIGILL`, atau sintesis penuh struktur kernel internal (`KTHREAD`/`KPROCESS`/`MDL`/`DPC`/variabel data kernel seperti `ExEventObjectType`), maka Wave 4B berhenti dengan laporan bloker terstruktur dan memisahkan subsistem emulasi kernel tersebut ke **Milestone 5**.
3. **Login Native, Plugin Gameplay, & Verifikasi Playable HSR (`Wave 4C`):**
   - Menutup seluruh 48 simbol OS unik pada **4 SDK login/jaringan terdaftar** (`AccountPlatNative`, `HYPass`, `HoYoNetworkSDK`, `HoYoSDKNetworkFallback`) dan simbol pada **9 plugin gameplay terdaftar** (`cri_ware_unity`, `cri_mana_vpx`, `kcp`, `xlua`, `xluau`, `GfxPluginHoYoChannel`, `HoYoChannel`, `Astrolabe`, `d3dcompiler_47`) *(Keputusan Implementer: gerbang `0 missing` OS Wave 4C fokus ketat pada 4+9 biner tersebut; plugin tambahan seperti `telemetry.dll`, `MiHoYoSDKUploader.dll`, atau `abci.dll` tidak ditarik ke M4 kecuali terbukti benar-benar dimuat dan memblokir jalannya game saat uji live)*:
     - Trait hook `CryptoProvider` (`linux-host` → implementasi `dlopen("libcrypto.so.3"/".4")` di `wayland-runner`) **(keputusan user 2A):** implementasi OpenSSL nyata untuk **hashing (`SHA256`/`SHA512`/`HMAC`) dan enkripsi simetris (`AES-CBC`/`AES-GCM`)** pada `bcrypt.dll` & hash CryptoAPI, sedangkan API kunci asimetris/BLOB legacy `advapi32.dll` (`CryptImportKey`, `CryptExportKey`, `CryptSignHashW`, `CryptGetUserKey`, dll.) dimulai sebagai *traced stub* dan hanya dipromosikan ke RSA (`EVP_PKEY`) + parser `PUBLICKEYBLOB`/`PRIVATEKEYBLOB` jika benar-benar terpanggil di jalur login live HSR.
     - IOCP 100% NTSync-only (`CreateIoCompletionPort`, `GetQueuedCompletionStatus`, `PostQueuedCompletionStatus`) dan Threadpool/TimerQueue (`QueueUserWorkItem`, `CreateTimerQueue*`, `CreateWaitableTimerW`, `InitOnceExecuteOnce`). *(Keputusan Implementer: dimulai dari `CompletionQueue` + event manual-reset `/dev/ntsync`; jika uji live membuktikan `HYPass.dll` memakai overlapped socket/file I/O nyata, penuntasan async dilakukan lewat worker `sys_poll` yang mendorong paket ke `CompletionQueue` dan men-signal event `/dev/ntsync`, tetap 100% NTSync-only tanpa `epoll`/`eventfd`.)*
     - `WinHttpCrackUrl`, `USER32` (`PeekMessageW` di `SymbolRegistry`, `EnumThreadWindows`, `SendMessageCallbackW`, `wvsprintfA`), dan modul tipis (`avrt.dll`, `psapi.dll`, `rpcrt4.dll`, `propsys.dll`, `mfplat.dll`, `wldap32.dll` +12 ordinal).
   - **Kriteria Lulus M4:** `StarRail.exe` menampilkan frame DX11 di Wayland, melewati inisialisasi `mhypbase.dll` / `HoYoKProtect`, menyelesaikan login native email/password (dengan verifikasi interaktif user untuk kredensial/akun), dan masuk ke dunia game playable dengan audio PipeWire, input keyboard/mouse/relative pointer lock, serta controller XInput stabil.

### Di Luar Lingkup M4 / Batas Eskalasi ke Milestone 5 (Non-Goals — Opsi A)
- **Browser Chromium In-Game Penuh (`zf_cef.dll` 575 simbol missing & multi-process `ZFGameBrowser.exe`):** Ditunda ke **Milestone 5** untuk notice, event webview, dan login OAuth pihak ketiga.
  - **Aturan batas M4 → M5 yang tegas:** Jika saat uji login nyata di Wave 4C server HSR **wajib** memunculkan captcha/login web berbasis `ZFGameBrowser.exe`/`zf_cef.dll` sebelum pemain bisa masuk dunia game dan ternyata tidak dapat dilewati dengan subset tipis, maka M4 tetap menyelesaikan seluruh target boot DX11 + `HoYoKProtect` + login native + plugin gameplay, lalu **M5 dibuka khusus untuk runtime Chromium/CEF**.
- **Anti-cheat kernel ring-0 asli (modul kernel Linux / VM hypervisor), DX12 (`vkd3d-proton`), X11/XWayland, Fsync/Esync, WoW64 32-bit.**

### Anti-Goals
- Meniru arsitektur multi-daemon Wine (`wineserver`, `services.exe`, `winedevice.exe`, `rpcss.exe`) atau menyalin/memodifikasi kode dari repositori `dolphin-proton`.
- Hardcode logika berdasarkan nama game (`"StarRail.exe"`, `"HoYoKProtect"`, dsb.) di dalam kode produksi runtime; seluruh konfigurasi memakai flag/env generik dan registrasi dinamis dari guest.
- Memasukkan `std`, `libc`, `libssl`, `libcrypto`, `libwayland`, `libvulkan`, atau `libpipewire` ke 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`).
- Menambahkan `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, `dead_code`, kata `dolphin`/`shadow` di luar header baris 1, atau meng-commit biner berhak cipta ke git.

---

## 3. Pendekatan yang Dipertimbangkan (Approaches)

| Pendekatan | Cara Kerja | Trade-off | Status |
|---|---|---|---|
| **Pendekatan 1: *In-Process Virtual SCM + Device/IRP Router Pure Rust (Bertahap Game-Driven)*** | Virtual SCM (`ServiceTable`) + `DeviceNamespace` `#![no_std]` di crate inti. Wave 4A menembus `UnityPlayer.dll` → DX11 Wayland & mengamati panggilan `mhypbase.dll` nyata; Wave 4B menyelesaikan `HoYoKProtect` di mode `safe` lebih dulu dan hanya mengaktifkan Embedded Kernel-API Host (`.sys` in-process) jika bukti live/server memaksanya; Wave 4C menutup 48 simbol SDK login + plugin gameplay sampai playable. | Paling ramping, 100% sesuai arsitektur pure Rust tanpa daemon Wine, menghindari 184 simbol `ntoskrnl`/`WDFLDR` yang tak terpakai jika mode `safe` sudah diterima server seperti di `dolphin-proton`, namun tetap punya jalur arsitektur `.sys` bersih tanpa rombak ulang. | **Dipilih (keputusan user)** |
| **Pendekatan 2: *Full User-Space Kernel Driver Host (`ntoskrnl` 179 + `WDFLDR` 4 + `HAL` 1) Sejak Awal*** | Membangun seluruh 184 simbol impor `HoYoKProtect.sys`, `DRIVER_OBJECT`, `DEVICE_OBJECT`, `IRP`, `MDL`, `KTIMER`, `KDPC`, dan tabel WDF sebelum menembus `UnityPlayer.dll`. | Biaya dan risiko awal sangat tinggi; di Wine sendiri `HoYoKProtect.sys` tercatat `initDriver Failed: Error [4,643,0]` karena pengecekan lingkungan kernel asli, sehingga belum tentu terpakai meski sudah dibangun penuh. | **Ditolak** |
| **Pendekatan 3: *Virtual SCM + Stub `DeviceIoControl` Murni Tanpa Jalur `.sys`*** | Menjawab SCM secara sintetis dan mengembalikan stub tetap pada `\\.\*` tanpa abstraksi `DeviceNamespace`/IRP. | Paling kecil, tetapi rapuh jika bukti live 4B menunjukkan perlunya handshake IOCTL nyata atau saat nanti mendukung game lain yang memuat driver `.sys`. | **Ditolak** |

---

## 4. Batasan Arsitektur & Desain Komponen

### 4.1 Peta Perubahan per Crate (Menjaga Kemurnian 4 Crate Inti `#![no_std]` + Miri)

```text
crates/
├── portable-executable/   # #![no_std], Miri-verified:
│                          #   - Audit & harden kalkulasi ukuran/RVA untuk PE64 jumbo (> 512 MB seperti GameAssembly.dll)
├── windows-runtime/       # #![no_std], Miri-verified:
│                          #   - service_table.rs: ServiceTable (Virtual SCM state machine: Stopped/Running, ServiceHandle)
│                          #   - device_namespace.rs: DeviceNamespace (\Device\* <-> \\.\* symlink, DeviceId, IoctlDispatch)
│                          #   - iocp_types.rs: CompletionPacket & CompletionQueue inline-first untuk IOCP NTSync-only
│                          #   - crypto_types.rs: konstanta algoritma BCrypt (SHA256/SHA512/AES/HMAC) & handle domain
│                          #   - compat_config.rs: tambah DriverMode { Safe, Host } (enum pengganti bool, via --driver-mode)
│                          #   - symbol_registry.rs: forwarding api-ms-win-*/ext-ms-win-*/kernelbase.dll + wave_four_*
├── linux-host/            # #![no_std], nol libc:
│                          #   - Loader diagnostics: cetak [LOAD-FAIL] modul/simbol saat LoadLibrary*/GetProcAddress = 0
│                          #   - Virtual SCM di advapi32 (ServiceTable + log [SCM])
│                          #   - DeviceNamespace hook di CreateFileW("\\.\*") + DeviceIoControl + CloseHandle (log [DEVIO])
│                          #   - Opsional Wave 4B (jika Mode Host dibutuhkan): kernel_driver_host.rs (subset ntoskrnl/hal/wdfldr)
│                          #   - IOCP (NtSyncEvent-backed CompletionQueue) + Threadpool/TimerQueue + sisa kernel32
│                          #   - Trait hook CryptoProvider untuk bcrypt.dll & advapi32 CryptoAPI (nol OpenSSL di linux-host)
│                          #   - Modul builtin tipis: avrt.dll, psapi.dll, rpcrt4.dll, propsys.dll, mfplat.dll
├── executable-runner/     # #![no_std], #![no_main], statis: terima --trace-loader & --driver-mode=safe|host
└── wayland-runner/        # std + dlopen:
                           #   - OpenSslCryptoProvider (dlopen libcrypto.so.3/.4) untuk bcrypt & CryptoAPI
                           #   - WinHttpCrackUrl di winhttp_api.rs
                           #   - USER32 tambahan (EnumThreadWindows, SendMessageCallbackW, wvsprintfA) + fix minor ShowCursor/RawInput bila kena hit live
```

### 4.2 Peta Handle Modul Builtin Baru (Melanjutkan `0x0001..0x001D`)

- `0x001E`: `avrt.dll` (2 simbol: `AvSetMmThreadCharacteristicsA`, `AvRevertMmThreadCharacteristics`)
- `0x001F`: `psapi.dll` (1 simbol: `GetProcessMemoryInfo` — membaca `/proc/self/statm` via raw syscall)
- `0x0020`: `rpcrt4.dll` (1 simbol: `UuidCreate` — memakai `sys_getrandom` menjadi UUID v4 valid)
- `0x0021`: `propsys.dll` (1 simbol: `PropVariantToStringAlloc`)
- `0x0022`: `mfplat.dll` (6 simbol traced stub aman untuk probing Media Foundation)
- `0x0023`–`0x0025` *(hanya didaftarkan bila jalur eskalasi `KernelDriverHost` aktif di Wave 4B)*: `ntoskrnl.exe`, `hal.dll`, `wdfldr.sys`.

### 4.3 Desain Detail Komponen Kunci

#### A. Diagnostik Boot & Forwarding API-Set (`Wave 4A`)
- **Flag `--trace-loader` (atau aktif bersama `--trace-symbols`):** setiap `LoadLibraryA/W/Ex*` yang gagal mencetak `[LOAD-MISS] LoadLibrary("<nama>")`, dan setiap `GetProcAddress` yang mengembalikan `0` mencetak `[PROC-MISS] GetProcAddress(<modul>, "<nama|#ord>")`. Ini langsung mengungkap panggilan persis yang memicu `__fastfail(7)` di `unityplayer.dll+0x1ada129`.
- **Forwarding DLL Sistem Windows modern:**
  - `kernelbase.dll` → diteruskan ke `kernel32.dll` (karena banyak API modern seperti `VirtualProtect`, `GetModuleHandleExW`, `Fls*`, `CompareStringEx`, `WaitOnAddress` dicari dinamis di `kernelbase.dll`).
  - `api-ms-win-core-*` → `kernel32.dll` (sudah ada, diperluas mencakup `api-ms-win-core-synch-*`, `api-ms-win-core-fibers-*`, `api-ms-win-security-*` → `advapi32.dll`, `ext-ms-win-ntuser-*` → `user32.dll`).
  - `advapi32.dll!SystemFunction036` (`RtlGenRandom`) → langsung diarahkan ke `sys_getrandom` (sangat sering dicari dinamis oleh CRT/Unity/SDK lewat `GetProcAddress(advapi32, "SystemFunction036")`).
- **Keamanan Image PE Jumbo (`GameAssembly.dll` 554 MB):** audit seluruh kalkulasi `size_of_image`, `VirtualAddress`, `rva_to_file_offset`, dan `sys_mmap` agar tidak ada overflow `u32` / batas inline `SmallVec` yang membengkak atau gagal `mmap` hint `ImageBase` (fallback `mmap(None, ...)` + relokasi `.reloc` sudah didukung dan diverifikasi pada ukuran > 512 MB).

#### B. Virtual SCM (`ServiceTable`) & `DeviceNamespace` (`Wave 4B`)
- **`ServiceTable` (`crates/windows-runtime/src/service_table.rs`, `#![no_std]`, Miri-verified):**
  - Newtype domain `ServiceManagerHandle(u64)` & `ServiceHandle(u64)` (rentang handle terpisah, tidak bertabrakan dengan `HandleTable` kernel).
  - Menyimpan daftar service terdaftar (`name_lower`, `binary_path`, `service_type`, `start_type`, `state: ServiceState { Stopped, StartPending, Running, StopPending }`).
  - Mendukung siklus penuh: `OpenSCManagerW` → `CreateServiceW` / `OpenServiceW` → `StartServiceW` → `QueryServiceStatus` / `QueryServiceStatusEx` → `ChangeServiceConfigW` → `ControlService(SERVICE_CONTROL_STOP)` → `DeleteService` → `CloseServiceHandle`.
  - Mencetak jejak `[SCM] CreateServiceW("<nama>", bin="<path>")`, `[SCM] StartServiceW("<nama>")`, dll. agar mudah diaudit.
- **`DeviceNamespace` (`crates/windows-runtime/src/device_namespace.rs`, `#![no_std]`, Miri-verified):**
  - Mengenali prefix path perangkat Win32 (`\\.\<nama>` atau `\\?\<nama>`, case-insensitive) di `CreateFileA`/`CreateFileW` sebelum resolusi filesystem biasa.
  - Memetakan nama perangkat ke `DeviceId` (handle `HandleEntry::VirtualDevice(DeviceId)` di `HandleTable`).
  - Saat `DeviceIoControl(handle, ioctl_code, in_buf, in_len, out_buf, out_len, bytes_returned, overlapped)` dipanggil pada `VirtualDevice`:
    - Mencetak `[DEVIO] dev="<nama>" ioctl=0x<kode> in=<n> out=<m>`.
    - Di **`DriverMode::Safe`**: menjalankan siklus Virtual SCM nyata (tanpa menambah flag CLI lain selain `--driver-mode=safe|host`) dan melayani respons `StartServiceW`/`DeviceIoControl` terkontrol yang diselaraskan dengan trace live `mhypbase.dll` dari Wave 4A agar mencegah crash/hang.
    - Di **`DriverMode::Host`** *(jalur eskalasi Wave 4B bila terbukti wajib, batas 1A)*: `StartServiceW` untuk service bertipe `SERVICE_KERNEL_DRIVER` (`0x1`) memuat `binary_path` (`.sys`) lewat `ModuleLoader`, memanggil `DriverEntry(&mut driver_obj, &registry_path)`, menampung registrasi `IoCreateDevice`/`IoCreateSymbolicLink` ke `DeviceNamespace`, dan meneruskan setiap `DeviceIoControl` sebagai `IRP_MJ_DEVICE_CONTROL` ke `driver_obj.major_function[14]` secara in-process pada level-API (tanpa `TEB↔KPCR` GS-switching maupun trap `SIGILL`; jika hal itu terbukti dibutuhkan, dicatat sebagai target M5).

#### C. Kriptografi (`CryptoProvider`), IOCP NTSync-Only, & Threadpool (`Wave 4C`)
- **Trait `CryptoProvider` (`crates/linux-host/src/crypto_provider.rs`, keputusan user 2A):**
  - Pola injeksi yang sama persis dengan `DnsResolver` dan `CryptoVerifier` di M3 (`Option<&'static dyn CryptoProvider>` di `RunnerOptions`) sehingga `linux-host` tetap `#![no_std]` nol `libc`.
  - Melayani secara nyata `bcrypt.dll` (`SHA256`, `SHA384`, `SHA512`, `SHA1`, `MD5`, `HMAC`, `AES` CBC/GCM via `EVP_MD_CTX` & `EVP_CIPHER_CTX` dari `libcrypto.so.3`/`.4` di `wayland-runner`) dan hash CryptoAPI dasar.
  - Fungsi kunci asimetris/BLOB legacy `advapi32.dll` (`CryptImportKey`, `CryptExportKey`, `CryptSignHashW`, `CryptGetUserKey`, `CryptGetProvParam`, `CryptEnumProvidersW`, `CryptSetHashParam`) didaftarkan terlebih dahulu sebagai *traced stub* dan hanya dipromosikan ke implementasi RSA (`EVP_PKEY`) + parser Key BLOB jika benar-benar terpanggil pada jalur login live HSR.
- **IOCP 100% NTSync-Only (`crates/windows-runtime/src/iocp_types.rs` + `linux-host`):**
  - Setiap `IoCompletionPort` memiliki `CompletionQueue` (`SmallVec` FIFO untuk paket `(bytes_transferred, completion_key, overlapped_ptr)`) + **1 event manual-reset `/dev/ntsync`** (`signaled` selama antrean non-kosong, `reset` saat antrean kosong).
  - `GetQueuedCompletionStatus` menunggu tepat pada event `/dev/ntsync` dengan timeout ms yang diminta — 100% NTSync-only tanpa `epoll`/`eventfd` tambahan. *(Keputusan Implementer: bila uji live membuktikan `HYPass.dll` mengaitkan socket/file overlapped nyata ke IOCP, dispatcher worker memakai `sys_poll` lalu mendorong paket ke `CompletionQueue` dan men-signal event `/dev/ntsync`.)*
- **Threadpool & TimerQueue:**
  - `QueueUserWorkItem` & `CreateTimerQueueTimer` dijalankan menggunakan `ThreadSpawner` yang sudah ada (di `wayland-runner` memakai `PosixThreadSpawner` ber-glibc TLS + `GS` TEB + `HostTebPage` agar callback guest aman memanggil Vulkan/OpenSSL/Win32).

---

## 5. Pecahan Wave Eksekusi Milestone 4

| Wave | Fokus Utama | Gerbang Kelulusan (Verification Gate) |
|---|---|---|
| **Wave 4A** | **Diagnostik Loader, Forwarding `kernelbase`/`api-ms-win-*`/`SystemFunction036`, & Tembus Boot `UnityPlayer.dll` → DX11 Wayland:** `--trace-loader`, perbaikan blocker `unityplayer.dll+0x1ada129`, audit/uji pemetaan PE jumbo (`GameAssembly.dll` 554 MB), dan iterasi promosi stub/bug live sampai `StarRail.exe` membuat jendela Wayland dan mempresentasikan frame DX11 via DXVK. | Fixture PE64 Wave 4A (`kernelbase`/`api-ms-win`/`SystemFunction036`/`--trace-loader`) PASS + **uji live `StarRail.exe` menembus `UnityPlayer.dll` → `UnityMain` → jendela Wayland + presentasi frame DX11 DXVK** + jejak empiris panggilan SCM/`DeviceIoControl` dari `mhypbase.dll` tercatat lengkap. |
| **Wave 4B** | **Virtual SCM (`ServiceTable`), `DeviceNamespace`, & Penyelesaian `HoYoKProtect.sys` / `mhypbase.dll`:** Implementasi `ServiceTable` + `DeviceNamespace` `#![no_std]` Miri-verified, 9 API SCM `advapi32.dll`, routing `CreateFileW("\\.\*")` + `DeviceIoControl`, dan (bila bukti empiris 4A/4B mewajibkan eksekusi `.sys`) aktivasi `KernelDriverHost` in-process (`DriverMode::Host`). | Fixture PE64 Wave 4B uji siklus penuh SCM (`CreateServiceW`→`StartServiceW`→`QueryServiceStatusEx`→`DeleteService`) + `DeviceIoControl` pada perangkat virtual PASS + **`StarRail.exe` lolos inisialisasi `mhypbase.dll`/`HoYoKProtect` hingga layar judul/login tanpa crash maupun kick driver**. |
| **Wave 4C** | **SDK Login Native (`bcrypt`/CryptoAPI/IOCP), Plugin Gameplay, & Playable Gate:** `CryptoProvider` (`OpenSSL` via `dlopen`), IOCP NTSync-only, Threadpool/TimerQueue, `WinHttpCrackUrl`, modul tipis (`avrt`, `psapi`, `rpcrt4`, `propsys`, `mfplat`, `wldap32` +12 ordinal), 0 missing OS pada 4 SDK login + 9 plugin gameplay, lalu uji live interaktif penuh hingga masuk dunia game HSR. | Fixture PE64 Wave 4C (BCrypt SHA-256/AES, IOCP NTSync, TimerQueue, `WinHttpCrackUrl`, `UuidCreate`) PASS + **`0 missing` OS pada seluruh SDK login & plugin gameplay** + **uji live HSR login native → masuk dunia game dengan audio PipeWire, input mouse/keyboard/pointer lock, & XInput** (atau batas eskalasi M5 terdokumentasi bila login server memaksa `zf_cef.dll` Chromium penuh). |

---

## 6. Keputusan yang Diserahkan kepada Builder (Builder Calls)

Hal-hal berikut diserahkan kepada penyusun rencana (`/writing-plans`) dan implementer selama tetap mematuhi `AGENTS.md` §7 dan kemurnian 4 crate inti:
- Tata letak file internal di dalam `linux-host` dan `wayland-runner` (pemecahan modul agar ukuran file tetap terkelola dan mudah direview).
- Daftar persis simbol `ntoskrnl.exe`/`hal.dll`/`wdfldr.sys` yang diimplementasikan di `KernelDriverHost` (hanya jika bukti live 4A/4B mengaktifkan `DriverMode::Host`, ditentukan berdasarkan urutan simbol yang benar-benar diimpor & dipanggil saat `DriverEntry`).
- Pembersihan minor Wave 3C (mis. `ShowCursor` initial count `0`, cleanup `/tmp/win64_exe_dir_*`, `GetRawInputData` `RID_HEADER`) yang relevan jika bersinggungan dengan kode yang disentuh di Wave 4A–4C.
- Detail urutan timeout bertahap uji live `StarRail.exe` (tetap mengikuti kebiasaan user: mulai uji singkat 15 detik untuk diagnosis cepat sebelum naik ke 60 detik atau sesi interaktif).
