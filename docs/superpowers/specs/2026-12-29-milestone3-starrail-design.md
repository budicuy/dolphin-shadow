# Dolphin-Shadow — Spesifikasi Desain Milestone 3: Menjalankan Honkai: Star Rail (`StarRail.exe`)

> **Status:** Disetujui & Dikunci (keputusan user Opsi A, Pendekatan 1, 1A, 2A + 4 keputusan teknis dikonfirmasi)
> **Lokasi Workspace:** `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (terisolasi penuh dari `dolphin-proton`)
> **Baseline:** Commit `e0fbff2` (`main`, Milestone 2 selesai: 241 simbol host + `ntdll`/`vulkan-1`, DXVK v3.2.1 30/30 frame DX11 di Wayland `EXIT=0`, 165/165 test lulus, 67/67 Miri lulus, Clippy `-D warnings` bersih, `win64-runner` statis `409K`, `win64-wayland-runner` `1.3M`)
> **Tanggal:** 2026-12-29
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

---

## 1. Tujuan & Konteks Empiris (Intent & Why)

Milestone 3 (**M3**) melanjutkan fondasi DXVK + Wayland yang sudah terbukti hidup di Milestone 2 ke **target game nyata pertama: Honkai: Star Rail (`StarRail.exe`, Unity DX11)** dengan pendekatan *game-driven* yang ramping.

Hasil inspeksi *read-only* langsung menggunakan `win64-wayland-runner inspect` pada baseline `e0fbff2` terhadap biner asli di `/mnt/SSD_Data/GAME/HSR/`:

| Biner Target | Ukuran | Status di `e0fbff2` | Catatan Kunci |
|---|---:|---|---|
| `StarRail.exe` | 669 KB | `44 ready / 30 missing` | 29 `kernel32.dll` + 1 `UnityPlayer.dll!UnityMain` |
| `UnityPlayer.dll` | 39,8 MB | `116 ready / 486 missing` | 22 DLL; inti Unity DX11, input, audio, `wintrust`, `ws2_32` |
| `GameAssembly.dll` | 580 MB | `87 ready / 233 missing` | 13 DLL; IL2CPP runtime, `ws2_32` (ordinal), `wldap32` (ordinal), `crypt32` |
| `mhypbase.dll` | 26,7 MB | `100 ready / 349 missing` | 18 DLL; `ws2_32` (ordinal), `wintrust`, `ntdll`, `advapi32` SCM, `Toolhelp32` |
| **Gabungan 4 Biner Inti** | — | **653 simbol unik hilang** | Tersebar di **27 DLL**; mengandung **58 impor ordinal** (`ws2_32` 33, `wldap32` 16, `oleaut32` 9) |
| `AkSoundEngine.dll` (plugin) | 3,0 MB | `65 ready / 49 missing` | Audio Wwise via COM WASAPI (`ole32!CoCreateInstance`, bukan hanya `winmm`) |
| `XInputInterface64.dll` (plugin) | 80 KB | `38 ready / 28 missing` | Memuat dinamis `xinput1_4.dll` / `xinput1_3.dll` / `xinput9_1_0.dll` via `LoadLibrary` |
| `AccountPlatNative.dll` / `HYPass.dll` / `HoYoNetworkSDK.dll` | 16 MB | — | Jaringan login memakai `ws2_32` + `crypt32` + `winhttp` + `bcrypt` (nol `secur32`) |
| `zf_cef.dll` (plugin Chromium) | 168 MB | `124 ready / 956 missing` | **Ditunda ke M4** (keputusan user Opsi A) |

Lingkungan host terverifikasi: `WAYLAND_DISPLAY=wayland-1`, `/dev/ntsync`, `libvulkan.so.1.4.370`, `libwayland-client.so.0.26.0`, `libpipewire-0.3.so.0.1612.0` + header `/usr/include/pipewire-0.3/`, `libssl.so.3` & `libssl.so.4`, `/etc/ssl/certs/ca-certificates.crt`, serta XML protokol `/usr/share/wayland-protocols/unstable/relative-pointer/relative-pointer-unstable-v1.xml` dan `/usr/share/wayland-protocols/unstable/pointer-constraints/pointer-constraints-unstable-v1.xml`.

---

## 2. Target (Goals), Non-Goals, dan Anti-Goals

### Target Milestone 3 (Goals — Opsi A)
1. **Resolusi Impor Ordinal & Proteksi Prioritas Builtin (`Wave 3A`):**
   - Menambahkan dukungan resolusi impor berbasis ordinal (`SymbolLookup::Ordinal(u16)`) pada `SymbolRegistry`, `BuiltinModuleRegistry`, `ModuleLoader`, dan `GetProcAddress` (termasuk pencarian ordinal via integer `< 0x10000`).
   - Menegakkan **prioritas modul builtin di atas DLL di disk** untuk modul sistem yang disediakan runtime (khususnya `vulkan-1.dll`, mencegah konflik dengan `StarRail_Data/Plugins/x86_64/vulkan-1.dll` maupun `winevulkan.dll`), sambil tetap mengizinkan DLL non-builtin dari disk (`dxgi.dll`, `d3d11.dll`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`).
2. **Prefix Tipis Berbasis Folder (`Wave 3A`):**
   - Struktur prefix ringan: `<prefix>/drive_c/` (root `C:\`), `<prefix>/drive_c/windows/Fonts/` (sinkronisasi/symlink aman dari direktori font sistem Linux agar tidak terjadi rekursi fallback font), direktori shader cache DXVK (`<prefix>/dxvk_cache/` atau env `DXVK_STATE_CACHE_PATH`), serta **pemetaan drive DOS non-`Z:`** (mis. huruf drive selain `Z:` untuk direktori game di host, tanpa pernah memetakan `/` root Linux ke `Z:` secara default).
3. **Proses & 3 Mekanisme Opt-In Generik Kompatibilitas Game (`Wave 3A` & `Wave 3B`):**
   - **Dilarang hardcode berdasarkan nama file `.exe`**. Seluruh mekanisme diaktifkan secara eksplisit melalui flag CLI / environment variable generik:
     1. **Emulasi parent process (`--emulate-parent-process=<nama>` / `WIN64_PARENT_PROCESS=steam.exe`):** `CreateProcessW` dasar + entri proses induk sintetis di `CreateToolhelp32Snapshot`/`Process32FirstW`/`Process32NextW`, `NtQuerySystemInformation(SystemProcessInformation)`, dan `GetStartupInfoW` — **tanpa IPC Steam client**.
     2. **`BLOCK_FIRST_REQ=1` di `ws2_32.dll` (keputusan user 2A):** Gerbang atomik satu kali per proses yang menolak panggilan **`connect()`/`WSAConnect()` pertama** dan panggilan **`send()`/`WSASend()` pertama** pada **socket TCP (`SOCK_STREAM`) non-loopback** (mengabaikan `127.0.0.0/8`, `::1`, dan socket UDP/DNS agar IPC lokal maupun resolusi DNS tidak menghabiskan jatah blokir) dengan `WSAECONNREFUSED` (mengembalikan `SOCKET_ERROR`), lalu semua panggilan berikutnya berjalan normal. `winhttp.dll` memakai tumpukan TCP/TLS tersendiri dan tidak terpengaruh gerbang `ws2_32` ini.
     3. **`STUB_WINTRUST=1` di `wintrust.dll`:** Men-stub `CryptCATAdminEnumCatalogFromHash` (mengembalikan handle valid `(HCATINFO)1`), `CryptCATAdminReleaseCatalogContext` (mengembalikan `TRUE`), dan `CryptCATCatalogInfoFromContext` (mengembalikan `TRUE`).
4. **Fondasi OS, Jaringan/TLS, Windowing Input, Audio PipeWire, & Controller XInput (`Wave 3A`–`Wave 3C`):**
   - **4 biner inti HSR mencapai `0 missing`** di `win64-wayland-runner inspect` melalui kombinasi **lapis fungsional penuh** (hot-path nyata) dan **lapis stub terinstrumentasi (`traced_stub`)** untuk API dingin yang selalu mencetak `[STUB] dll!simbol` (terfilter `--trace-module`) jika terpanggil saat runtime.
   - **Windowing & Input Wayland (`Wave 3B` & `Wave 3C`):** Win32 message loop (`PeekMessageA/W`, `GetMessageA/W`, `TranslateMessage`, `DispatchMessageA/W`, `SendMessageA/W`, `PostQuitMessage`, `ShowWindow`, `GetAsyncKeyState`/`GetKeyState`, `GetRawInput*`), jembatan `wl_seat` (`wl_keyboard` + `wl_pointer`) → antrean pesan `WndProc`, serta **Wayland relative mouse & pointer lock** (`zwp_relative_pointer_manager_v1` + `zwp_pointer_constraints_v1`) untuk kamera 3D.
   - **Jaringan & HTTPS/TLS (`Wave 3B`):** `ws2_32.dll` (nama + 33 ordinal ke socket Linux IPv4/IPv6 + DNS), `crypt32.dll` (memuat root CA dari `/etc/ssl/certs/ca-certificates.crt` atau path CA standar distro), dan `winhttp.dll` (HTTP/HTTPS memakai `dlopen` ke `libssl.so.3`/`libssl.so.4` di `crates/wayland-runner` untuk `HYPass.dll`/`AccountPlatNative.dll`).
   - **Audio PipeWire (`Wave 3B`):** `ole32.dll`/`oleaut32.dll` COM dasar + **WASAPI COM minimal (`IMMDeviceEnumerator`, `IMMDevice`, `IAudioClient`, `IAudioRenderClient`)** yang terhubung ke **`libpipewire-0.3.so.0`** via `dlopen` (melayani Wwise `AkSoundEngine.dll`) plus timer presisi `winmm.dll` (`timeGetTime`, `timeBeginPeriod`, `timeEndPeriod`).
   - **Controller XInput (`Wave 3C`):** Builtin **`xinput1_4.dll`** (plus alias `xinput1_3.dll` dan `xinput9_1_0.dll`) membaca gamepad Linux langsung via **`evdev`/`hidraw`** (tombol, analog stick, trigger, dan rumble/FF opsional) — tanpa DirectInput.
5. **Bukti Konkret Akhir Milestone 3 (`Wave 3C`):**
   - Setiap wave memiliki **fixture PE64 freestanding** yang diverifikasi otomatis (ordinal/prefix/CreateProcess/parent emulation di 3A; message loop/socket `BLOCK_FIRST_REQ`/wintrust `STUB_WINTRUST`/WASAPI PipeWire di 3B; XInput/relative mouse di 3C).
   - **Uji boot live `StarRail.exe` nyata** di atas Wayland + DXVK v3.2.1 dengan prefix tipis + 3 flag opt-in hingga `StarRail.exe` → `UnityPlayer.dll` → `GameAssembly.dll` berhasil membuat window Wayland, menginisialisasi DX11 DXVK, mempresentasikan frame nyata, dan mencapai layar judul / antarmuka login (serta iterasi promosi stub `[STUB]` yang benar-benar terpanggil di jalur boot).
   - **Batas Selesai Wave 3C (keputusan user 1A):** Apabila `StarRail.exe` berhasil boot hingga presentasi frame DX11 di Wayland / layar judul dengan audio PipeWire, XInput, jaringan, dan 3 rule opt-in aktif, lalu langkah login terhenti khusus karena membutuhkan **`zf_cef.dll` (Chromium WebView)** atau penolakan sisi server akibat ketiadaan driver kernel **`HoYoKProtect.sys`**, maka **Milestone 3 dinyatakan lulus & ditutup**, dan blocker spesifik tersebut dicatat terstruktur sebagai bahan **Milestone 4**.

### Di Luar Lingkup Milestone 3 (Non-Goals)
- **`zf_cef.dll` (Chromium Embedded Framework, 956 simbol tambahan):** Ditunda ke **Milestone 4** bila antarmuka login/notice/captcha web in-game HSR terbukti mewajibkan browser CEF penuh.
- **DirectInput (`dinput8.dll`)** untuk controller (`InControlNative.dll` cukup dibiarkan jatuh ke XInput atau stub aman; fokus controller hanya XInput via `evdev`/`hidraw`).
- **OpenGL (`opengl32.dll` penuh), Vulkan guest-native selain DXVK, DX12 (`vkd3d-proton`), X11/XWayland, Fsync/Esync, WoW64 32-bit.**
- **Emulasi kernel driver anti-cheat (`HoYoKProtect.sys`):** Driver kernel Windows tidak dijalankan; panggilan SCM (`OpenSCManagerW`/`CreateServiceW`/`StartServiceW`) ditangani secara aman dan ter-log.

### Anti-Goals
- Hardcode logika khusus terhadap string `"StarRail.exe"` atau nama game apa pun di dalam kode runtime.
- Memasukkan dependensi `std`, `libc`, `libpipewire`, `libssl`, `libwayland`, atau `libvulkan` ke 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`).
- Menyalin kode atau memodifikasi repositori saudara `dolphin-proton`.
- Meng-commit biner game berhak cipta (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`, `dxgi.dll`, `d3d11.dll`) ke git.
- Menambahkan `#[allow(...)]`, `.unwrap()`, `.expect()`, `dead_code`, kata `dolphin`/`shadow` di luar header copyright, atau struct ABI memakai `usize`/`isize`.

---

## 3. Pendekatan yang Dipertimbangkan (Approaches)

| Pendekatan | Cara Kerja | Trade-off | Status |
|---|---|---|---|
| **Pendekatan 1: *Game-Driven Tiered Builtins + Fail-Loud Traced Stubs*** | Lapis fungsional penuh untuk seluruh hot-path HSR (loader ordinal, prefix tipis, `CreateProcessW` + parent opt-in, `kernel32` inti, `user32` message loop + `wl_seat` + relative mouse/pointer lock, `ws2_32` + `BLOCK_FIRST_REQ=1`, `crypt32` Linux CA + `winhttp` TLS, `wintrust` + `STUB_WINTRUST=1`, COM WASAPI → PipeWire, `xinput1_4` → `evdev`), ditambah `traced_stub` yang mencetak `[STUB] dll!func` untuk ~350–400 simbol dingin. | Tercepat mencapai boot nyata `StarRail.exe` tanpa kerja sia-sia untuk API yang tak pernah dipanggil (`wldap32`, `wlanapi`, `opengl32`, SCM, DialogBox), tetap patuh `dead_code = "deny"`. Perlu iterasi pendek promosi stub di Wave 3C bila ada simbol dingin yang ternyata terpanggil. | **Dipilih (keputusan user)** |
| **Pendekatan 2: *Spec-First Complete Implementation*** | Implementasi penuh perilaku Win32 untuk seluruh 653 simbol di 27 DLL terlebih dahulu sebelum mencoba boot `StarRail.exe`. | Minim kejutan stub saat boot pertama, tetapi sangat lambat dan mengimplementasikan banyak subsistem mati pada jalur DX11. | **Ditolak** |
| **Pendekatan 3: *Wine DLL Passthrough*** | Memuat DLL sistem Wine (`ws2_32.dll`, `ole32.dll`, `crypt32.dll`) dari disk. | Melanggar prinsip pure-Rust `#![no_std]` + NTSync-only serta memicu rantai ketergantungan `ntdll`/Unix-call Wine yang konflik dengan loader kita. | **Digugurkan** |

---

## 4. Batasan Arsitektur & Desain Komponen

### 4.1 Pemisahan Tanggung Jawab Crate (Mempertahankan 4 Crate Inti `#![no_std]` + Miri)

```text
crates/
├── portable-executable/   # #![no_std], nol libc, Miri-verified (tetap utuh; parser ordinal sudah ada)
├── windows-runtime/       # #![no_std], nol libc, Miri-verified:
│                          #   - SymbolLookup::Ordinal pada SymbolRegistry + tabel simbol M3
│                          #   - PrefixConfig & DriveMap murni (C:\ + drive non-Z:, normalisasi & validasi)
│                          #   - ProcessEnv / CompatOptions (parent_process, block_first_req, stub_wintrust)
│                          #   - Win32 message queue murni (MsgLayout 48B, ring buffer per-thread, WndProc dispatch state)
│                          #   - Pemetaan tombol evdev → XINPUT_STATE fixed-width (16B) & pemetaan PEM/DER CA
├── linux-host/            # #![no_std], nol libc:
│                          #   - BuiltinModuleRegistry: resolusi nama & ordinal + prioritas builtin-over-disk
│                          #   - TracedStubRegistry: trampoline / handler stub fail-loud dengan [STUB] + TraceFilter
│                          #   - Prefix manager Linux syscalls (mkdir, sync symlink Fonts/, DXVK cache env)
│                          #   - CreateProcessW (fork/exec atau child launch minimal) + Toolhelp32/NtQuerySystemInformation
│                          #   - kernel32 inti tambahan, ntdll tambahan, advapi32 registry/RNG, bcrypt, shell32, shlwapi
│                          #   - ws2_32 raw Linux syscalls (socket/connect/send/recv/poll/setsockopt + BLOCK_FIRST_REQ=1)
│                          #   - wintrust (STUB_WINTRUST=1) & crypt32 CA store reader (openat/read /etc/ssl/certs/...)
│                          #   - winmm timer (clock_gettime) & stub dingin terinstrumentasi lintas DLL OS
├── executable-runner/     # #![no_std], #![no_main], statis (win64-runner): menerima flag prefix & opt-in generik
└── wayland-runner/        # std + dlopen (win64-wayland-runner):
                           #   - USER32 message loop penuh + wl_seat (wl_keyboard/wl_pointer) → WndProc
                           #   - Wayland relative-pointer-unstable-v1 & pointer-constraints-unstable-v1 (ClipCursor/RawInput/Lock)
                           #   - Builtin ole32/oleaut32 COM + WASAPI → dlopen("libpipewire-0.3.so.0")
                           #   - Builtin xinput1_4.dll (+ alias 1_3 / 9_1_0) → /dev/input/event* (evdev) & hidraw
                           #   - Builtin winhttp.dll → HTTPS via dlopen("libssl.so.3" / "libssl.so.4") + CA sistem Linux
                           #   - DNS getaddrinfo (hook resolver glibc ke ws2_32 agar /etc/nsswitch & systemd-resolved bekerja penuh)
```

> **Catatan Arsitektur Penting (`DNS`, `CreateProcessW`, `crypt32`, & `winhttp` — Keputusan Implementer):**
> - **DNS (`DnsResolver`):** Socket mentah `ws2_32` (`socket`, `connect`, `send`, `recv`, `select`, `WSAPoll`, `setsockopt`, `getsockname`, `ioctlsocket`) diletakkan di `linux-host` (raw Linux syscall, `#![no_std]`), sedangkan resolusi DNS `getaddrinfo`/`getnameinfo` memakai hook opsional `DnsResolver` (pola serupa `ThreadSpawner` di M2) sehingga `win64-wayland-runner` memakai `getaddrinfo` glibc (`/etc/hosts`, `systemd-resolved`, IPv4/IPv6) dan `win64-runner` tetap bebas `libc`.
> - **`CreateProcessW` (`ProcessSpawner` + NTSync wait bridge):** Menggunakan trait `ProcessSpawner` yang diinjeksi runner (serupa `ThreadSpawner`). Untuk target PE32+ `.exe`, `wayland-runner` meluncurkan ulang `/proc/self/exe` melalui `posix_spawn` (aman pada proses multi-thread Vulkan/Wayland, tidak pernah `fork()` tanpa `exec`) sambil meneruskan `--prefix`, `--drive`, dan flag opt-in serta inheritance stdio; `win64-runner` memakai `vfork`/`execve` statis atau mode minimal. Setiap child handle memelihara sebuah **event manual-reset `/dev/ntsync` nyata** yang di-signal oleh monitor `waitpid` saat proses anak selesai, sehingga `WaitForSingleObject`/`WaitForMultipleObjects` tetap 100% NTSync-only dan `GetExitCodeProcess` mengembalikan exit code asli.
> - **Verifikasi X.509 `crypt32.dll` (`CryptoVerifier`):** Pembacaan & enumerasi bundle CA sistem Linux (`/etc/ssl/certs/ca-certificates.crt` + fallback distro) serta framing PEM/DER murni berada di `windows-runtime` + `linux-host` (`#![no_std]`, Miri-verified). Validasi rantai & tanda tangan X.509 nyata (`CertGetCertificateChain`, `CertVerifyCertificateChainPolicy`) dilakukan melalui hook opsional `CryptoVerifier` yang diinjeksi `wayland-runner` berbasis `dlopen("libcrypto.so.3"/".4")`; di `win64-runner` headless tetap berfungsi untuk enumerasi CA store.
> - **`winhttp.dll` (Sync + `WINHTTP_FLAG_ASYNC`):** Karena hasil inspeksi `HYPass.dll` mengimpor penuh 20 simbol `winhttp.dll` termasuk `WinHttpSetStatusCallback`, `winhttp.dll` di `crates/wayland-runner` dibangun di atas `dlopen("libssl.so.3"/".4")` (zero crate eksternal, tetap *offline-clean*) dan mendukung baik mode sinkron HTTP/1.1+HTTPS (chunked transfer & redirect) maupun **`WINHTTP_FLAG_ASYNC`** melalui worker thread ber-`HostTebPage`/`GS` yang mengeksekusi callback `WINHTTP_STATUS_CALLBACK` (`extern "win64"`) ke kode guest dengan aman.

### 4.2 Peta Handle Modul Builtin & Kebijakan Prioritas Builtin

Melanjutkan rentang `0xFFFF_0000_0000_0001..0009` dari M2:
- `0x0001`–`0x0009` (tetap): `kernel32`, `msvcrt`, `advapi32`, `setupapi`, `version`, `user32`, `gdi32`, `vulkan-1`, `ntdll`.
- `0x000A`–`0x001E` (baru di M3):
  - Core (`linux-host`): `ws2_32` (`0x000A`), `crypt32` (`0x000B`), `wintrust` (`0x000C`), `shell32` (`0x000D`), `shlwapi` (`0x000E`), `bcrypt` (`0x000F`), `winmm` (`0x0010`), `iphlpapi` (`0x0011`), `wldap32` (`0x0012`), `dbghelp` (`0x0013`), `powrprof` (`0x0014`), `normaliz` (`0x0015`), `wlanapi` (`0x0016`), `hid` (`0x0017`), `imm32` (`0x0018`), `opengl32` (`0x0019`).
  - Runner grafis/media (`wayland-runner`): `ole32` (`0x001A`), `oleaut32` (`0x001B`), `winhttp` (`0x001C`), `xinput1_4` (`0x001D`, juga mendaftarkan alias nama `xinput1_3.dll` & `xinput9_1_0.dll` ke resolver yang sama).
- **Aturan Prioritas Builtin vs Disk (`ModuleLoadPolicy`):**
  - Setiap modul yang terdaftar di `BuiltinModuleRegistry` ditandai `BuiltinPriority::OverrideDisk` (default untuk semua DLL sistem Win32 + `vulkan-1.dll`) agar file lokal game seperti `StarRail_Data/Plugins/x86_64/vulkan-1.dll` atau DLL sisa prefix tidak pernah membajak jembatan host.
  - **`ModuleLoader::load_library_inner` wajib mengekstrak *basename*** (membuang prefix direktori `\`/`/`) sebelum memeriksa `BuiltinModuleRegistry` agar pemuatan path penuh seperti `D:\HSR\StarRail_Data\Plugins\x86_64\vulkan-1.dll` tetap dialihkan ke builtin `vulkan-1.dll`.
  - DLL yang tidak terdaftar sebagai builtin (`dxgi.dll`, `d3d11.dll`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`, `AkSoundEngine.dll`, `XInputInterface64.dll`, dll.) dimuat dari urutan pencarian standar (direktori executable → `StarRail_Data/Plugins/x86_64` bila diminta via path/DLL directory → `<prefix>/drive_c/windows/system32`).

### 4.3 Mekanisme `TracedStub` & Resolusi Ordinal

- **`BuiltinModuleRegistry`** menyimpan dua titik masuk opsional per modul:
  - `resolve_by_name: fn(&str) -> Option<VirtualAddress>`
  - `resolve_by_ordinal: Option<fn(u16) -> Option<VirtualAddress>>`
- **`SymbolRegistry`** di `windows-runtime` menambahkan entri ordinal (mis. `(dll, ordinal)` → nama kanonis & status `Ready`) sehingga `inspect` melaporkan `[READY] WS2_32.dll!#16` alih-alih `[MISSING]`.
- **Traced Stub (`traced_stub`):**
  - Alih-alih satu alamat stub anonim yang tak bisa dilacak saat dipanggil, setiap simbol dingin yang terdaftar memakai trampoline unik (dihasilkan lewat makro tipis tanpa `#[allow]` atau tabel thunk statis berindeks ID simbol) yang memanggil `log_unimplemented_stub(stub_id)`:
    1. Jika `TraceFilter` aktif atau secara default pada pemanggilan pertama tiap `stub_id` (deduplikasi via `AtomicBool` agar tidak membanjiri log pada frame loop 60 FPS), cetak `[STUB] <dll>!<simbol> (first call, returning <nilai>)` ke stderr.
    2. Kembalikan nilai kegagalan aman sesuai konvensi Win32 (`0` / `FALSE` / `E_NOTIMPL` / `ERROR_CALL_NOT_IMPLEMENTED` + `SetLastError`).
  - Dengan desain ini, saat uji live `StarRail.exe` di Wave 3C kita langsung melihat daftar **tepat** stub dingin apa saja yang benar-benar disentuh HSR dan dalam urutan apa.

### 4.4 Prefix Tipis & 3 Rule Opt-In Generik

1. **Mode Dual Prefix (`--prefix=<dir>` / `WIN64_PREFIX=<dir>` — Keputusan Implementer):**
   - **Mode Flat Legacy (saat `--prefix` & `WIN64_PREFIX` tidak diberikan):** Mempertahankan perilaku M1/M2 (`C:\` memetakan langsung ke direktori executable tanpa membuat `drive_c/` maupun symlink `Fonts/` di folder fixture/build), sehingga seluruh test & fixture M1/M2 tetap lulus 100% tanpa efek samping.
   - **Mode Prefix Tipis (saat `--prefix=<dir>` atau `WIN64_PREFIX=<dir>` diberikan):**
     - `<prefix>/drive_c/windows/system32/` (tempat `dxgi.dll`, `d3d11.dll` bila tidak diletakkan di direktori exe).
     - `<prefix>/drive_c/windows/Fonts/` — saat inisialisasi prefix, sinkronisasi non-rekursif (symlink per berkas `.ttf`/`.otf`/`.ttc` dari `/usr/share/fonts` & `~/.local/share/fonts`, mengabaikan symlink melingkar) agar font Windows/Unity selalu tersedia tanpa rekursi fallback.
     - `<prefix>/drive_c/users/player/AppData/{Local,LocalLow,Roaming}/` — dilayani oleh `SHGetFolderPathW` & `SHGetKnownFolderPath` (Unity menyimpan `Player.log`, registry/PlayerPrefs, dan cache di `AppData\LocalLow`).
     - `<prefix>/dxvk_cache/` — diekspos otomatis ke guest melalui `DXVK_STATE_CACHE_PATH` (jika user belum menyetelnya).
     - **Pemetaan Drive DOS Non-`Z:` (`--drive <HURUF>=<PATH_LINUX>`, default: drive `D:` → direktori induk executable bila executable berada di luar `drive_c/`):**
       - `C:` selalu memetakan ke `<prefix>/drive_c/`.
       - Drive huruf lain (`D:`..`Y:`) dapat dipetakan secara eksplisit; **huruf `Z:` tidak pernah dipetakan otomatis ke `/` Linux** untuk menghindari kebocoran filesystem root dan bug game yang memindai drive.
       - `GetLogicalDrives`, `GetLogicalDriveStringsW`, `GetDriveTypeW`, dan `GetVolumeInformationW` hanya melaporkan drive yang terdaftar di `DriveMap`.
       - `GetModuleFileNameW` / `GetModuleFileNameA` pada modul utama memakai path Windows asli dari `DriveMap` (menggantikan hardcode `"C:\\app.exe"` M1/M2).
2. **Konfigurasi Opt-In Generik (`CompatOptions`):**
   - `--emulate-parent-process=<nama.exe>` atau env `WIN64_PARENT_PROCESS=<nama.exe>`: menyuntikkan entri proses induk sintetis (PID `4000`, nama `<nama.exe>`) dan `ParentProcessId = 4000` pada proses saat ini saat ditanya lewat `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` + `Process32FirstW`/`Process32NextW` serta `NtQuerySystemInformation(SystemProcessInformation)`.
   - `--block-first-net-req` atau env `BLOCK_FIRST_REQ=1` **(keputusan user 2A):** di `ws2_32.dll`, `FIRST_CONNECT_BLOCKED: AtomicBool` dan `FIRST_SEND_BLOCKED: AtomicBool` hanya aktif untuk **socket TCP (`SOCK_STREAM`) dengan tujuan non-loopback** (mengabaikan `127.0.0.0/8`, `::1`, dan socket UDP/DNS). Masing-masing men-`swap(true)` pada panggilan pertama `connect()`/`WSAConnect()` dan `send()`/`WSASend()` → mengeset `WSASetLastError(WSAECONNREFUSED)` (`10061`) dan mengembalikan `SOCKET_ERROR` (`-1`); panggilan ke-2 dst. langsung berjalan normal ke kernel Linux. `winhttp.dll` tidak berbagi gerbang ini.
   - `--stub-wintrust` atau env `STUB_WINTRUST=1`: di `wintrust.dll`, `CryptCATAdminEnumCatalogFromHash` mengembalikan `1` (`(HCATINFO)1`), `CryptCATAdminReleaseCatalogContext` mengembalikan `1` (`TRUE`), dan `CryptCATCatalogInfoFromContext` mengisi path katalog valid & mengembalikan `1` (`TRUE`). Saat flag tidak aktif, `wintrust.dll` tetap mengembalikan status default tanpa bypass.

### 4.5 Desain Subsistem Grafis/Media/Input di `crates/wayland-runner`

1. **Message Loop & `wl_seat` → `WndProc` (`Wave 3B`):**
   - `windows-runtime::window_types` diperluas dengan struct `#[repr(C)] MsgLayout` (`48` byte fixed-width + `const` asserts) dan antrean pesan per-thread `MessageQueue` (ring buffer inline-first berbasis `[MsgLayout; 64]` + overflow aman, Miri-verified).
   - `wayland_client.rs` mengikat `wl_seat` → `wl_keyboard` (keymap/key/modifiers → `WM_KEYDOWN`/`WM_KEYUP`/`WM_CHAR` + status `GetAsyncKeyState` 256-key table) dan `wl_pointer` (motion/button/axis → `WM_MOUSEMOVE`/`WM_LBUTTONDOWN`/dll. + `WM_INPUT` untuk `GetRawInputData`).
   - `PeekMessageW`/`GetMessageW` memompa event Wayland (`wl_display_dispatch_pending` + `poll` non-blocking/blocking) lalu mengeluarkan pesan dari `MessageQueue`; `DispatchMessageW` memanggil `WndProc` guest dengan ABI `extern "win64"`.
2. **Wayland Relative Mouse & Pointer Lock (`Wave 3C`):**
   - Tabel `wl_interface` statis diverifikasi langsung terhadap XML sistem:
     - `/usr/share/wayland-protocols/unstable/relative-pointer/relative-pointer-unstable-v1.xml` (`zwp_relative_pointer_manager_v1` / `zwp_relative_pointer_v1`)
     - `/usr/share/wayland-protocols/unstable/pointer-constraints/pointer-constraints-unstable-v1.xml` (`zwp_pointer_constraints_v1` / `zwp_locked_pointer_v1`)
   - Diaktifkan otomatis saat guest memanggil `ClipCursor(rect)` (atau `RegisterRawInputDevices` mouse + `ShowCursor(FALSE)`): mengunci pointer ke `wl_surface` aktif dan menyalurkan delta relatif (`dx_unaccel`, `dy_unaccel`) ke `GetRawInputData` (`RIM_TYPEMOUSE`, `MOUSE_MOVE_RELATIVE`) dan `WM_MOUSEMOVE`. Dilepas bersih saat `ClipCursor(NULL)` atau kehilangan fokus `wl_keyboard::leave`.
3. **Audio PipeWire via COM WASAPI (`Wave 3B`):**
   - Memuat `libpipewire-0.3.so.0` lewat `dlopen` (residen `OnceLock` seperti `libwayland-client` dan `libvulkan`), menjalankan `pw_thread_loop` terpisah dengan stream playback (`PW_DIRECTION_OUTPUT`, `SPA_AUDIO_FORMAT_F32` stereo 48 kHz default, ring buffer lock-free SPSC untuk callback `process` tanpa blokir mutex di thread RT PipeWire).
   - `ole32.dll!CoCreateInstance` mengenali `CLSID_MMDeviceEnumerator` (`{BCDE0395-E52F-467C-8E3D-C4579291692E}`) dan mengembalikan vtable COM Win64 `IMMDeviceEnumerator` → `IMMDevice` → `IAudioClient` (`GetMixFormat`, `Initialize`, `GetBufferSize`, `GetCurrentPadding`, `GetService(IID_IAudioRenderClient)`, `Start`, `Stop`) → `IAudioRenderClient` (`GetBuffer`, `ReleaseBuffer`).
   - Degradasi aman: jika daemon PipeWire tidak tersedia (mis. lingkungan headless/CI), fallback ke sink silent ber-timer agar game tidak crash saat audio tidak ada.
4. **Controller XInput via `evdev`/`hidraw` (`Wave 3C`):**
   - Builtin `xinput1_4.dll` (plus alias `xinput1_3.dll`, `xinput9_1_0.dll`) mengekspor `XInputGetState`, `XInputSetState`, `XInputGetCapabilities`, `XInputEnable`, `XInputGetBatteryInformation`, plus ordinal standar `#100` (`XInputGetStateEx` untuk tombol Guide).
   - Memindai `/dev/input/event*` memakai `ioctl` `EVIOCGBIT`/`EVIOCGABS` untuk mendeteksi hingga 4 gamepad aktif (`user_index 0..4`), memetakan sumbu/tombol ke struct `#[repr(C)] XInputStateLayout` (`16` byte fixed-width + `const` asserts), dan menulis efek force-feedback `FF_RUMBLE` untuk `XInputSetState` bila perangkat mendukung.

---

## 5. Pecahan Wave Eksekusi Milestone 3

| Wave | Fokus Utama | Target Verifikasi |
|---|---|---|
| **Wave 3A** | **Loader Ordinal, Prioritas Builtin, Prefix Tipis, Proses & OS Core:** Resolusi `SymbolLookup::Ordinal`, prioritas builtin-over-disk, `TracedStub` infrastruktur, `PrefixConfig` + `DriveMap` non-`Z:` + sync `Fonts/` + `DXVK_STATE_CACHE_PATH`, `CreateProcessW` + emulasi parent opt-in `steam.exe` (`Toolhelp32` + `NtQuerySystemInformation`), penuntasan `kernel32` (247), `ntdll` (4), `advapi32` (51), `shell32` (6), `shlwapi` (18), `bcrypt` (1), `version` (3), `setupapi` (6), plus stub dingin (`wldap32`, `dbghelp`, `powrprof`, `normaliz`, `wlanapi`, `iphlpapi`). | `StarRail.exe`: **`0 missing`** (siap masuk `UnityMain`); fixture PE64 Wave 3A uji ordinal, prefix non-`Z:`, sync `Fonts/`, `CreateProcessW`, & parent process opt-in; Miri & Clippy 0 warning. |
| **Wave 3B** | **Jaringan/TLS, `wintrust`, Windowing Message Loop, & Audio PipeWire/WASAPI:** `ws2_32` (50 simbol termasuk 33 ordinal + `BLOCK_FIRST_REQ=1` + hook `DnsResolver`), `crypt32` (21 simbol, root CA Linux), `wintrust` (9 simbol + `STUB_WINTRUST=1`), `winhttp` HTTPS (`libssl.so.3`/`.4`), `user32` (110 simbol: message loop + `wl_seat` keyboard/mouse → `WndProc` + raw input), `gdi32` (12), `imm32`/`opengl32`/`hid` (stub terinstrumentasi), `winmm` (23), `ole32`/`oleaut32` (COM + **WASAPI → PipeWire `libpipewire-0.3.so.0`**). | **4 biner inti HSR (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`) + `AkSoundEngine.dll` mencapai `0 missing`**; fixture PE64 Wave 3B uji `BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`, HTTPS TLS CA, `PeekMessageW`/`WndProc` Wayland, & WASAPI PipeWire sine/silence stream; Miri & Clippy bersih. |
| **Wave 3C** | **XInput `evdev`, Wayland Relative Mouse/Pointer Lock, & Live Boot `StarRail.exe`:** Builtin `xinput1_4.dll` (+ alias) berbasis `evdev`/`hidraw`, `zwp_relative_pointer_manager_v1` + `zwp_pointer_constraints_v1`, uji boot live `StarRail.exe` dengan DXVK v3.2.1 + prefix tipis + 3 rule opt-in HSR, dan promosi iteratif stub `[STUB]` yang benar-benar terpanggil sampai layar judul/login HSR tampil dan merespons input. | Fixture PE64 Wave 3C (XInput + pointer lock), **boot live `StarRail.exe` menampilkan frame DX11 di Wayland + audio + input + jaringan hingga layar judul/login**, seluruh test workspace + Miri + audit statis `AGENTS.md` 100% lulus. |

---

## 6. Keputusan yang Diserahkan kepada Implementer (Builder Calls)

Hal-hal berikut sengaja diserahkan kepada perencana/implementer di tahap `/writing-plans` selama tetap mematuhi `AGENTS.md` §7 dan batas crate di §4.1:
- Detail tata letak internal modul/file di dalam `linux-host` dan `wayland-runner` (pemecahan file agar tetap rapi & mudah dibaca).
- Pemetaan lengkap nomor ordinal standar Windows x64 untuk `ws2_32.dll` (`#1..#151`), `oleaut32.dll` (`#2..#24`), dan `wldap32.dll` (`#14..#301`).
- Strategi implementasi trampoline `traced_stub` (mis. makro penghasil fungsi `extern "win64"` per entri agar 100% bebas `#[allow]` dan kompatibel strict provenance).
- Detail pemilihan path fallback CA bundle lintas distro (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`) serta fallback `dlopen` antara `libssl.so.3` dan `libssl.so.4`.
- Urutan promosi stub dingin saat debugging live `StarRail.exe` di Wave 3C berdasarkan log aktual `[STUB]` dan `--trace-module`.
