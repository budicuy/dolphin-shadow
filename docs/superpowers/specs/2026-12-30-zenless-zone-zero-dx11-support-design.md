# Desain: Dukungan Zenless Zone Zero (Jalur DX11 Bertahap)

**Tanggal:** 2026-12-30  
**Status:** Disetujui pengguna (lanjut ke rencana implementasi)  
**Ukuran Pekerjaan:** Proyek (lintas 4 crate: `windows-runtime`, `linux-host`, `wayland-runner`, `executable-runner` + verifikasi live iteratif)

---

## 1. Intensi & Alasan

Setelah refactor modular Fase 1–5 selesai (`HEAD = 05a8e7f`), runtime ini telah menjalankan satu game Unity IL2CPP penuh (`StarRail.exe`) dengan Wayland, DXVK (`d3d11.dll` + `dxgi.dll`), Split-Plane Chromium IPC, audio PipeWire, dan Unified Input Fabric. Langkah berikutnya adalah menambahkan dukungan **Zenless Zone Zero (`ZenlessZoneZero.exe` v3.4.0)** yang sudah terinstal di `/mnt/SSD_Data/GAME/ZZZ/`.

Pengguna menetapkan prioritas eksplisit: **jalankan ZZZ di jalur DX11 (DXVK) terlebih dahulu**. Jalur DX12 hanya akan dibuka sebagai desain terpisah apabila pengujian live membuktikan ZZZ benar-benar tidak dapat dijalankan di DX11.

Selain membuat ZZZ playable, pekerjaan ini menjadi bukti nyata bahwa arsitektur modular baru (§10 `AGENTS.md`) mampu menampung game kedua secara bersih tanpa cabang atau hack spesifik judul game di dalam `crates/`.

---

## 2. Tujuan, Non-Tujuan, dan Anti-Tujuan

### Tujuan (Goals)
1. Menutup seluruh **19 simbol impor OS statis yang hilang** pada biner inti ZZZ (`UnityPlayer.dll` 18 simbol termasuk `pdh.dll`, dan `GameAssembly.dll` 1 simbol `OLEAUT32.dll!#15`) lewat mekanisme katalog & slot `BUILTIN_*_HANDLE` generik.
2. Menjalankan `ZenlessZoneZero.exe` pada **prefix terisolasi `/tmp/zzz_live`** menggunakan DXVK DX11/DXGI (`d3d11.dll`, `dxgi.dll`), termasuk flag `-force-d3d11` apabila Unity default memilih backend selain DX11.
3. Menutup gap runtime tambahan secara bertahap (TDD RED → GREEN) hanya untuk plugin/API yang **benar-benar dimuat atau dipanggil** saat eksekusi live hingga ZZZ mencapai alur playable: **startup → Chromium/CEF login & verifikasi → loading world → gameplay/combat + audio + input (mouse/keyboard/gamepad)**.
4. Menetapkan **gerbang keputusan DX12** yang terukur berbasis bukti log nyata, sehingga tim tahu kapan cukup berhenti di DX11 dan kapan harus membuka desain DX12 terpisah.

### Non-Tujuan (Non-Goals)
1. Implementasi backend **DX12** (`d3d12.dll`, `d3d12core.dll`, upscaler `amd_fidelityfx_*_dx12.dll`, NVIDIA Streamline `sl.*.dll`, DLSS `nvngx_*.dll`, XeSS `libxess*.dll`) — di luar lingkup kecuali gerbang pivot DX12 terpicu.
2. Implementasi penuh spekulatif untuk 5 plugin ekstra dan 2 DLL root yang belum terbukti aktif di mode DX11 (`discord_partner_sdk.dll`, `RichTapWSDK_x64_Release.dll`, `AVProMovieCapture.dll`, `FlydigiHaptics.dll`, `libScePad.dll`, `sl.interposer.dll`, `WinPixEventRuntime.dll`), khususnya puluhan simbol C++ STL `MSVCP140` (`std::basic_streambuf` / `std::basic_ostream`).
3. Fitur launcher UI, pengelola profil game berbasis file konfigurasi, atau perubahan pada jalur `dolphin-proton`.
4. Perbaikan minor dokumentasi/komentar sisa refactor Fase 3–5 (tetap di luar ruang lingkup agar diff fokus).

### Anti-Tujuan (Anti-Goals)
- **Hack spesifik game** (cabang `if exe_name == "ZenlessZoneZero.exe"` atau nama judul game di folder/tipe/fungsi/test `crates/`).
- **Merusak regresi HSR** atau mengubah/menghapus state `/tmp/hsr_live/user_registry.bin`.
- **Menumpuk stub mati** yang tidak diuji atau tidak pernah dipanggil runtime.
- **Menebak penyebab crash** lewat loop patch `crash_handler.rs` → build → tunggu, melanggar `AGENTS.md` §9.

---

## 3. Kendala Permanen

- Patuhi seluruh aturan `AGENTS.md` §1–§10:
  - Dilarang menyentuh repositori saudara (`dolphin-proton`) maupun memodifikasi berkas instalasi game (`/mnt/SSD_Data/GAME/ZZZ/` atau `/mnt/SSD_Data/GAME/HSR/`).
  - Tetap 5 crate di workspace; 4 crate inti `#![no_std]` tanpa `std`/`libc`/dependensi baru.
  - Line-1 header persis `// Copyright (c) budicuy by dolphin developer 2026` di setiap file `.rs`.
  - Nol `#[allow(...)]`, nol `.unwrap()`/`.expect()`, `dead_code = "deny"`, `// SAFETY:` pada setiap blok `unsafe`, compile-time `size_of`/`offset_of!` assertions pada struct ABI `#[repr(C)]`.
  - Semua file `.rs` produksi `<= 1.000` baris (`<= 1.200` baris total termasuk test); gunakan `<folder>/mod.rs`.
  - Nol penamaan historis (`wave*`, `m1..m9`, `phase*`, `round*`) dan nol penamaan judul game di `crates/`.
  - Jangan menimpa slot `0x32` (`BUILTIN_DWRITE_HANDLE`) yang dicadangkan untuk stub PE64 4 KiB `dwrite.dll`.
  - Urutan kunci mutex wajib tetap: `USER32_STATE -> GDI_BITMAP_TABLE -> EVDEV_HUB`.
- **Lingkungan prefix:** `/tmp/zzz_live` sudah ada (berisi `drive_c/windows/system32/{d3d11.dll, dxgi.dll}`, `dxvk_cache/`, `.runtime-ipc/`). Jangan campur dengan `/tmp/hsr_live`.
- **Terminologi dokumentasi:** Seluruh rancangan teknis dibangun murni secara clean-room tanpa komponen eksternal terlarang; tidak ada penyebutan nama proyek emulasi lain di docs, komentar, maupun rencana.
- **Git:** Jangan push ke remote tanpa permintaan eksplisit pengguna.

---

## 4. Pendekatan yang Dipertimbangkan

| Pendekatan | Ringkasan | Trade-off | Keputusan |
|---|---|---|---|
| **1. Tutup Gap Inti + Uji Live DX11 Bertahap** | Tambah 19 simbol inti (`UnityPlayer.dll` + `GameAssembly.dll`) via TDD, lalu langsung uji live di `/tmp/zzz_live` (DX11). Tutup gap plugin ekstra hanya saat benar-benar dimuat/dipanggil runtime. | Paling cepat menuju login/world, minim stub spekulatif yang tak terpakai, langsung menguji kelayakan DX11. Kekurangan: mungkin perlu beberapa iterasi perbaikan berdasarkan log runtime nyata. | **Dipilih pengguna** |
| **2. Tutup Seluruh Gap Impor Statis Sekaligus** | Lengkapi ~244 simbol OS yang hilang di 9 biner (`discord_partner_sdk`, `RichTapWSDK`, `sl.interposer`, `AVProMovieCapture`, `WinPixEventRuntime`, `FlydigiHaptics`, `libScePad`, `UnityPlayer`, `GameAssembly`) sebelum uji live pertama. | Menurunkan risiko crash plugin terlambat dan memperkaya runtime lintas game. Kekurangan: beban awal besar, khususnya simbol mangled `MSVCP140` yang belum tentu aktif di DX11. | Ditolak |
| **3. Spike Live DX11 Tanpa Ubah Kode** | Jalankan `ZenlessZoneZero.exe` apa adanya di `/tmp/zzz_live` untuk menangkap kegagalan pertama. | Nol perubahan kode di awal. Kekurangan: hampir pasti langsung terhenti di impor hilang `UnityPlayer.dll` (`pdh.dll` dll.) sebelum mencapai tahap inisialisasi grafis. | Ditolak |

---

## 5. Hasil Audit Statis Saat Ini (Basis Fakta)

Audit dijalankan menggunakan `./target/release/win64-wayland-runner inspect` terhadap `/mnt/SSD_Data/GAME/ZZZ/` (v3.4.0).

### Biner Inti & Webview
- `ZenlessZoneZero.exe`: 8 siap, 1 non-OS (`UnityPlayer.dll!UnityMain`).
- `UnityPlayer.dll` (38 MB): 544 siap, **18 simbol OS hilang**.
- `GameAssembly.dll` (576 MB): 332 siap, **1 simbol OS hilang** (`OLEAUT32.dll!#15`).
- `mhypbase.dll`, `AccountPlatNative.dll`, `zf_cef.dll` (161 MB), `ZFGameBrowser.exe`, `ZFEmbedWeb.dll`, `chrome_elf.dll`, `HoYoNetworkSDK.dll`, `HYPass.dll`, `AkSoundEngine.dll`, `cri_ware_unity.dll`, `cri_mana_vpx.dll`, `d3dcompiler_47.dll`, `telemetry.dll`, `amd_ags_x64.dll`, `amd_fidelityfx_loader_dx12.dll`, `hdiffz.dll`, `hpatchz.dll`, `MasteringSuite.dll`, `XGamingRuntimeThunks.dll`: **0 simbol OS hilang** (entri `[MISSING]` hanya merujuk sesama DLL game seperti `zf_cef.dll`/`chrome_elf.dll` atau DLL DXVK `d3d11.dll`/`dxgi.dll`).
- `ZenlessZoneZero_Data/boot.config` tidak memaksa backend grafis tertentu (`wait-for-native-debugger=0`, `vr-enabled=0`, `hdr-display-enabled=0`, `single-instance=`).
- `UnityPlayer.dll` mengandung opsi CLI `-force-d3d11` maupun `-force-d3d12` (terkonfirmasi dari string biner: 52 kemunculan `d3d11`, 155 kemunculan `d3d12`, 5 `force-d3d11`, 5 `force-d3d12`, 16 `vulkan`).

### 5 Plugin Ekstra + 2 DLL Root dengan Gap Impor (Ditangguhkan ke Fase Iteratif Runtime)
| Biner | Jumlah Gap | Kelompok DLL/Simbol Utama |
|---|---:|---|
| `RichTapWSDK_x64_Release.dll` | 84 | `MSVCP140` (56), `VCRUNTIME140*` (6), `api-ms-win-crt-*` (12), `CFGMGR32` (4), `SETUPAPI` (2), `OLEAUT32` (2), `HID` (1), `KERNEL32` (1) |
| `sl.interposer.dll` | 67 | `MSVCP140` (41), `VCRUNTIME140*` (8), `api-ms-win-crt-*` (17), `KERNEL32` (1) |
| `discord_partner_sdk.dll` | 38 | `KERNEL32` (17), `api-ms-win-core-synch-l1-2-0` (`WaitOnAddress`/`WakeByAddress*`, 3), `qwave.dll` (4), `ntdll` (4), `propsys` (2), `WINMM` (2), `WS2_32` (2), `ADVAPI32` (1), `avrt` (1), `cfgmgr32` (1), `OLEAUT32` (1) |
| `AVProMovieCapture.dll` | 14 | `MSVFW32.dll` (6), `ole32` (5), `OLEAUT32` (1), `SHLWAPI` (1), `KERNEL32` (1) |
| `WinPixEventRuntime.dll` | 11 | `MSVCP140` (4), `api-ms-win-crt-*` (4), `VCRUNTIME140_1` (1), `ADVAPI32` (1), `KERNEL32` (1) |
| `FlydigiHaptics.dll` | 7 | `KERNEL32` (3), `AVRT` (2), `ADVAPI32` (1), `HID` (1) |
| `libScePad.dll` | 4 | `HID` (2), `KERNEL32` (1), `WINMM` (1) |

---

## 6. Rancangan Teknis Tahap 1 — Penutupan 19 Simbol Inti

### 6.1 Inventaris Lengkap & Penempatan Kanonik

| # | DLL | Simbol / Ordinal | Makna Resmi Win64 | Lokasi Implementasi | Strategi Perilaku |
|---:|---|---|---|---|---|
| 1 | `kernel32.dll` | `QueryFullProcessImageNameA` | Nama file citra proses ANSI | `linux-host/src/win32/kernel32/` (di samping `QueryFullProcessImageNameW`) | Delegasi ke logika `QueryFullProcessImageNameW`, konversi UTF-16 → ASCII/ANSI dengan null terminator dan cek ukuran buffer (`ERROR_INSUFFICIENT_BUFFER`). |
| 2 | `kernel32.dll` | `GetNumaNodeProcessorMask` | Bitmask prosesor per NUMA node | `linux-host/src/win32/kernel32/` (di samping `GetNumaHighestNodeNumber`) | Untuk `node == 0`, tulis bitmask 8 CPU logis (`0x00FF`, konsisten dengan konvensi `GetSystemInfo`, `GetProcessAffinityMask`, dan `GetLogicalProcessorInformationEx` di codebase) dan kembalikan `1`; node > 0 → `SetLastError(ERROR_INVALID_PARAMETER)` dan kembalikan `0`. |
| 3 | `kernel32.dll` | `GetActiveProcessorGroupCount` | Jumlah processor group aktif | `linux-host/src/win32/kernel32/` | Kembalikan `1` (sistem satu grup, ≤ 64 thread logis). |
| 4 | `kernel32.dll` | `SetThreadGroupAffinity` | Mengatur affinity grup thread | `linux-host/src/win32/kernel32/` | Validasi pointer `group_affinity` (`Group == 0`); simpan `previous_group_affinity` bila non-null (isi mask aktif `0x00FF` & `Group = 0`), kembalikan `1`; pointer null atau grup ≠ 0 → `0`. |
| 5 | `user32.dll` | `EnumDisplaySettingsA` | Mode layar ANSI | `wayland-runner/src/win32/user32/` (di samping `EnumDisplaySettingsW`) | Delegasi ke logika `EnumDisplaySettingsW` dengan konversi nama device ANSI → UTF-16 dan pengisian `DEVMODEA` (compile-time size/offset assertion). |
| 6 | `user32.dll` | `MapVirtualKeyExA` | Pemetaan virtual key ANSI | `wayland-runner/src/win32/user32/` (di samping `MapVirtualKeyExW`) | Delegasi langsung ke `u32_map_virtual_key_ex_w` (scan code / VK ASCII identik pada rentang dasar; map karakter UTF-16 ke byte ANSI aman). |
| 7 | `user32.dll` | `wsprintfA` | Format string variadik Win64 (`WINAPIV`) | `wayland-runner/src/win32/user32/dispatch.rs` | Trampoline ABI Win64 tipis (`global_asm!`) yang menyimpan `r8`/`r9` ke shadow space `[rsp+0x18]`/`[rsp+0x20]` lalu meneruskan `(rcx, rdx, rsp+0x18)` ke **`user32_wvsprintf_a`** yang sudah tersedia. |
| 8 | `advapi32.dll` | `LookupPrivilegeValueA` | Lookup LUID privilege ANSI | `linux-host/src/win32/advapi32/registry_api.rs` (di samping `LookupPrivilegeValueW`) | Validasi `luid_out`; delegasi/tulis LUID non-nol stabil dan kembalikan `1` (sejalan dengan perilaku `LookupPrivilegeValueW`). |
| 9 | `advapi32.dll` | `ConvertStringSecurityDescriptorToSecurityDescriptorW` | Parse string SDDL ke security descriptor | `linux-host/src/win32/advapi32/token_crypto.rs` (atau `registry_api.rs` bila lebih dekat) | Alokasi descriptor minimal valid melalui `PROCESS_HEAP_HANDLE` (konsisten dengan `advapi32_convert_sid_to_string_sid_w` dan dapat dibebaskan `win64_local_free`), isi `size_out` bila non-null, kembalikan `1`; pointer output null → `ERROR_INVALID_PARAMETER` & `0`. |
| 10 | `advapi32.dll` | `MakeAbsoluteSD` | Konversi self-relative SD ke absolute SD | `linux-host/src/win32/advapi32/` | Validasi parameter wajib (`p_self_relative_sd`, `lpdw_absolute_sd_size`, dan pointer ukuran sub-komponen). Jika buffer kurang, laporkan ukuran minimal dan `SetLastError(ERROR_INSUFFICIENT_BUFFER)` → `0`; jika cukup, tulis header `SECURITY_DESCRIPTOR` revisi `1` valid tanpa ACL wajib → `1`. |
| 11 | `ws2_32.dll` | `WSASocketA` | Pembuatan socket ANSI | `linux-host/src/win32/ws2_32/mod.rs` (di samping `WSASocketW`) | Konversi `lp_protocol_info` (diabaikan untuk transport TCP/UDP standar bila null atau di-forward ke socket standar) dan delegasi ke `ws2_socket_w`. |
| 12 | `ws2_32.dll` | Ordinal `#53` (`getprotobyname`) | Lookup protokol (`"tcp"`, `"udp"`, `"icmp"`, `"ip"`) | `linux-host/src/win32/ws2_32/mod.rs` | Petakan string protokol lowercase statis ke `PROTOENT` `#[repr(C)]` statis per protokol (`p_proto`: IP=0, ICMP=1, TCP=6, UDP=17) lengkap dengan `const _: () = assert!(...)`; nama tak dikenal/null → kembalikan null + `WSAHOST_NOT_FOUND` atau `0`. |
| 13–18 | `pdh.dll` | `PdhOpenQueryW`, `PdhAddEnglishCounterW`, `PdhCollectQueryData`, `PdhGetFormattedCounterValue`, `PdhEnumObjectItemsW`, `PdhCloseQuery` | Performance Data Helper (telemetri CPU/RAM Unity) | `linux-host/src/win32/misc/pdh.rs` (slot `0x40`) | Implementasi minimal aman: `PdhOpenQueryW` menulis handle sintetis non-nol dan mengembalikan `ERROR_SUCCESS` (`0`); `PdhAddEnglishCounterW` menulis counter handle sintetis non-nol dan mengembalikan `ERROR_SUCCESS` (`0`); `PdhCollectQueryData` → `0`; `PdhGetFormattedCounterValue` mengisi `PDH_FMT_COUNTERVALUE` (`CStatus = 0`, nilai `0` untuk tipe long/double/large) → `0`; `PdhEnumObjectItemsW` mengembalikan `PDH_MORE_DATA` (`0x8000_07D2`) jika kapasitas kurang atau daftar kosong null-terminated bila cukup; `PdhCloseQuery` memvalidasi handle dan mengembalikan `0`. |
| 19 | `oleaut32.dll` | Ordinal `#15` (`SafeArrayCreate`) | Pembuatan `SAFEARRAY` OLE | `wayland-runner/src/win32/ole/oleaut32.rs` | Alokasi descriptor `SAFEARRAY` + buffer data terinisialisasi nol untuk `cDims >= 1` dan `rgsabound` valid (hitung elemen via `checked_mul`, cek ukuran elemen `vt` yang didukung, simpan `pvData`, `cbElements`, `cDims`, `rgsabound`). Input tidak valid/overflow/tipe terlarang (`VT_EMPTY`, `VT_NULL`, `VT_ARRAY`, `VT_BYREF`) → kembalikan `null`. |

### 6.1.1 Keputusan Perancang: Sinkronisasi Pendamping `SAFEARRAY` (`oleaut32.dll` `#16`, `#17`, `#19`, `#20`, `#23`)
*Catatan keputusan:* Hasil pemeriksaan `builder check` menemukan bahwa `GameAssembly.dll` mengimpor `#15`, `#16`, `#17`, `#19`, `#20`, `#23`, dan `#24` secara bersamaan, **dan** label `canonical_name` pada `crates/windows-runtime/src/symbols/catalog_browser_gui.rs:520-523` saat ini tertukar/keliru (`#16` tertulis `"SafeArrayDestroyData"` padahal seharusnya `"SafeArrayDestroy"`; `#19` tertulis `"SafeArrayGetLBound"` padahal seharusnya `"SafeArrayGetUBound"`; `#20` tertulis `"SafeArrayGetUBound"` padahal seharusnya `"SafeArrayGetLBound"`).
- **Keputusan Tahap 1:** Selain `#15` (`SafeArrayCreate`), Tahap 1 ikut mengimplementasikan pendamping langsungnya terhadap layout `SAFEARRAY` yang sama agar array tidak bocor atau gagal saat di-query `GameAssembly.dll`:
  - `#16` `SafeArrayDestroy` (membebaskan `pvData` dan descriptor `SAFEARRAY`),
  - `#17` `SafeArrayGetDim` (mengembalikan `cDims`),
  - `#19` `SafeArrayGetUBound` (`lLbound + cElements - 1` untuk dimensi 1-based valid),
  - `#20` `SafeArrayGetLBound` (`lLbound` untuk dimensi 1-based valid),
  - `#23` `SafeArrayAccessData` (memvalidasi descriptor lalu mengisi `*ppvData = pvData`).
- Perbaiki 3 entri `canonical_name` yang keliru/tertukar di `catalog_browser_gui.rs:520-523`.
- Perbarui `crates/wayland-runner/src/win32/ole/tests.rs`: assertion jumlah ordinal `22 → 23`, dan ganti pemanggilan nol-argumen `#17` di baris `212` dengan test berargumen valid (`SAFEARRAY` valid & null pointer) supaya tidak meneruskan nilai acak di `rcx` ke implementasi nyata.

### 6.2 Slot `BUILTIN_PDH_HANDLE`
- Tambahkan `pub const BUILTIN_PDH_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0040);` pada `crates/linux-host/src/win32/handles.rs`.
- Perbarui `ALL_BUILTIN_HANDLES` (63 → 64 entri) dan rentang assertion unit test `0x01..=0x40` (slot `0x32` tetap `BUILTIN_DWRITE_HANDLE`).
- Daftarkan 1 baris `"pdh.dll"` di `register_core_builtins(...)` pada `crates/linux-host/src/win32/mod.rs`.

### 6.3 Katalog Simbol Domain di `windows-runtime`
- Tambahkan varian baru pada `SymbolId` di `crates/windows-runtime/src/symbols/types.rs`:
  - `SystemCompat(u16)`
  - `SystemCompatOrdinal(u16)`
- Buat file katalog baru `crates/windows-runtime/src/symbols/catalog_system_compat.rs` berisi:
  - **17 simbol bernama** (`SYSTEM_COMPAT_EXTRA_SYMBOLS`: 4 `kernel32`, 3 `user32`, 3 `advapi32`, 1 `ws2_32`, 6 `pdh`).
  - **2 simbol ordinal** (`SYSTEM_COMPAT_ORDINALS`: `ws2_32.dll!#53` `"getprotobyname"`, `oleaut32.dll!#15` `"SafeArrayCreate"`).
- Layering di `registry.rs`: **pertahankan `FULL_SYMBOLS` / `FULL_ALL_ORDINALS` tidak berubah jika ada test lama yang mengunci angka 1.713 / 110**, ATAU perluas `SymbolRegistry::full()` untuk merujuk ke slice gabungan terbaru (`SYSTEM_COMPAT_SYMBOLS` / `SYSTEM_COMPAT_ALL_ORDINALS`) dan perbarui hanya test jumlah `full()` yang relevan. Pilihan tepat ditentukan builder dengan prioritas: `SymbolRegistry::full()` **wajib** memuat seluruh 19 simbol baru sehingga `win64-wayland-runner inspect` dan runtime loader langsung mengenalinya (memperbarui konstanta test `full()` bila perlu).

---

## 7. Rancangan Teknis Tahap 2 — Uji Live DX11 & Penutupan Gap Iteratif

### 7.1 Lingkungan Uji Terisolasi
Gunakan `/tmp/zzz_live` (terpisah penuh dari `/tmp/hsr_live`). Perintah uji awal:
```bash
WAYLAND_DISPLAY=wayland-1 \
XDG_RUNTIME_DIR=/run/user/1000 \
DISPLAY=:0 \
DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
DXVK_HUD=devinfo,fps,frametimes,submissions,drawcalls,pipelines,memory,cs,gpuload \
./target/release/win64-wayland-runner run \
  --prefix=/tmp/zzz_live \
  --drive=D=/mnt/SSD_Data/GAME/ZZZ \
  --emulate-parent-process=steam.exe \
  --block-first-net-req \
  --stub-wintrust \
  --driver-mode=safe \
  -- /mnt/SSD_Data/GAME/ZZZ/ZenlessZoneZero.exe -force-d3d11
```
Catatan:
- Simpan log ke direktori scratch percakapan (jangan di repo).
- Jika terjadi crash/hang/stack overflow, diagnosa dalam 1 run dengan `gdb` (`set follow-fork-mode child`) atau `coredumpctl` sesuai `AGENTS.md` §9 (cantumkan nama fungsi/baris atau RVA `.pdata` eksak).

### 7.2 Aturan Penutupan Gap Plugin Ekstra (Hanya yang Terbukti Aktif)
Setiap kali log live berhenti atau gagal karena simbol/DLL baru:
1. Konfirmasi dengan `inspect` / `gdb` simbol tepat mana yang dibutuhkan.
2. Terapkan secara generik sesuai `AGENTS.md` §10:
   - `qwave.dll` / `msvfw32.dll` (jika muncul dari `discord_partner_sdk.dll` / `AVProMovieCapture.dll`): tambah slot `0x41+` di `handles.rs` dan file `win32/misc/<dll>.rs`.
   - `WaitOnAddress` / `WakeByAddressSingle` / `WakeByAddressAll` (`api-ms-win-core-synch-l1-2-0.dll` sudah di-forward ke `kernel32.dll` di `aliases.rs`): implementasikan berbasis futex/ntsync di `linux-host/src/win32/kernel32/` (jika aktif).
   - `HID` / `CFGMGR32` (`libScePad.dll`, `FlydigiHaptics.dll`, `RichTapWSDK`): periksa apakah butuh `HidD_GetFeature`/`HidD_SetFeature`/`HidP_MaxUsageListLength` di `wayland-runner/src/win32/input_api/hid/` atau `CM_*` di `linux-host/src/win32/misc/cfgmgr32.rs`.
   - `MSVCP140` / `VCRUNTIME140*` (`RichTapWSDK`, `sl.interposer`, `WinPixEventRuntime`): jika ternyata wajib dimuat di DX11, periksa lebih dulu apakah ZZZ memang memerlukannya atau gagal graceful; hanya implementasikan subset yang benar-benar dipanggil.
3. Setiap penambahan wajib melalui siklus **TDD (RED → GREEN)** terlebih dahulu sebelum verifikasi live berikutnya.

### 7.3 Gerbang Keputusan Pivot ke DX12
Pekerjaan tetap berada di jalur DX11 **selama** kegagalan berasal dari simbol Win32, webview/CEF, jaringan, audio, input, atau bug runtime yang dapat diperbaiki di lapisan OS/DXVK.

Pivot ke **desain baru DX12** hanya dilakukan apabila log live membuktikan **salah satu** kondisi berikut:
1. `ZenlessZoneZero.exe` / `UnityPlayer.dll` mengabaikan `-force-d3d11` dan secara paksa memuat `d3d12.dll` / `D3D12CreateDevice` lalu berhenti tanpa fallback ke D3D11.
2. Inisialisasi renderer D3D11 gagal karena fitur/shader yang memang hanya tersedia di jalur D3D12 pada versi v3.4.0 ini.
3. Pengguna secara eksplisit meminta mengaktifkan DX12 / FidelityFX DX12 / DLSS / XeSS.

Jika gerbang pivot terpicu, hentikan patch DX11 yang tidak relevan, catat bukti log eksak, dan jalankan `/brainstorming` baru khusus backend DX12.

### 7.4 Batas Otomatisasi & Handoff Verifikasi Manusia
*Keputusan perancang:* Karena agen tidak menyimpan kredensial akun game, CAPTCHA/2FA, pendengaran audio langsung, maupun gamepad fisik, batas eksekusi otomatis rencana ini adalah:
1. **Otomatis (agen):** Build, seluruh gerbang test/Miri/Clippy, audit `inspect` ZZZ (`0` simbol OS hilang pada `UnityPlayer.dll` & `GameAssembly.dll`), peluncuran live DX11 di `/tmp/zzz_live`, verifikasi log `vkQueuePresentKHR` aktif (DXVK `D3D11`), dan kemunculan jendela/modal login Chromium/CEF (`ZFGameBrowser.exe`) tanpa crash — beserta perbaikan iteratif TDD untuk setiap gap/crash yang muncul sampai tahap ini.
2. **Handoff ke pengguna:** Login akun & verifikasi 2FA/CAPTCHA, pengecekan ketajaman teks visual, masuk world & combat, kualitas audio PipeWire, serta responsivitas gamepad fisik. Setiap bug pasca-login yang dilaporkan pengguna kemudian ditangani dalam siklus diagnostik `AGENTS.md` §9 + TDD.

---

## 8. Strategi Pengujian & Gerbang Verifikasi

1. **Unit test TDD (RED → GREEN)** untuk setiap handler dari 19 simbol inti mencakup 3 jalur (`happy`, `boundary`, `error`), dengan pola nama `<komponen>_<skenario>_<hasil_diharapkan>`.
   - `wsprintfA`: uji 0 arg, 1–2 register arg (`r8`, `r9`), > 2 argumen (di stack Win64), string kosong, dan batas buffer `1024` byte.
   - `SafeArrayCreate` (`#15`) + pendamping (`#16`, `#17`, `#19`, `#20`, `#23`): uji `1D`, `2D`, tipe valid, `cDims == 0`, overflow elemen, `VT_BYREF`/`VT_EMPTY`/`VT_NULL`, null `rgsabound`, `GetDim`, `GetLBound`/`GetUBound` (verifikasi tidak tertukar), `AccessData`/`UnaccessData`, `Destroy`, serta null pointer pada seluruh pendamping. Perbarui assertion `count == 22 → 23` dan ganti test nol-argumen `#17` di `ole/tests.rs`.
   - `pdh.dll`: uji open → add counter → collect → formatted value → enum buffer kurang (`PDH_MORE_DATA`) vs cukup → close (termasuk handle tidak valid/null).
   - `getprotobyname` (`#53`): uji `"tcp"`, `"udp"`, case-insensitive, nama tidak dikenal, dan null.
   - `QueryFullProcessImageNameA`, `GetNumaNodeProcessorMask`, `GetActiveProcessorGroupCount`, `SetThreadGroupAffinity`, `EnumDisplaySettingsA`, `MapVirtualKeyExA`, `LookupPrivilegeValueA`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `MakeAbsoluteSD`, `WSASocketA`: masing-masing uji 3 jalur termasuk buffer kurang & null pointer.
2. **Miri:** `cargo +nightly miri test -p portable-executable -p windows-runtime` → 0 UB, 0 leak, 0 pelanggaran provenance.
3. **Clippy:** `cargo clippy --workspace --all-targets -- -D warnings` → 0 warning.
4. **Full workspace test:** `cargo test --workspace -- --test-threads=1` → semua lulus (termasuk regresi HSR E2E `e2e_plugins_compat.rs`).
5. **Release static build:** `RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release --workspace` dan pastikan `win64-runner` tetap statis murni.
6. **Audit `inspect` ZZZ:** `UnityPlayer.dll` dan `GameAssembly.dll` menunjukkan **0 `[MISSING]` OS simbol** (hanya impor non-OS bila ada).
7. **Verifikasi live DX11 bertahap:** catat bukti log untuk setiap checkpoint:
   - Startup & `vkQueuePresentKHR` aktif (DXVK `D3D11`).
   - Layar login & modal Chromium/CEF (`ZFGameBrowser.exe`) tampil tajam + input keyboard/Ctrl+V berfungsi.
   - Masuk ke world/kota, audio PipeWire berjalan, input mouse/keyboard/gamepad responsif, stabil tanpa `SIGSEGV`/`SIGBUS`/`SIGABRT`.
   - Pastikan `/tmp/hsr_live/user_registry.bin` tidak berubah.

---

## 9. Hal yang Diserahkan ke Builder

- Pemecahan sub-commit dan urutan task rencana implementasi (disarankan: katalog `windows-runtime` → `pdh.dll` & `handles.rs` → `kernel32`/`advapi32`/`ws2_32` → `user32`/`oleaut32` → verifikasi gerbang + uji live DX11 iteratif).
- Penentuan apakah `SymbolRegistry::full()` memperpanjang langsung `FULL_SYMBOLS` atau menambah konstanta `SYSTEM_COMPAT_SYMBOLS` lalu menunjuk `full()` ke konstanta baru (selama `full()` dan `win64-wayland-runner` mengenali seluruh 19 simbol baru tanpa merusak test historis yang tak perlu).
- Detil layout struct `#[repr(C)]` `SAFEARRAY` / `PROTOENT` / `SECURITY_DESCRIPTOR` / `DEVMODEA` / `PDH_FMT_COUNTERVALUE` (wajib memakai fixed-width integer dan compile-time `size_of` + `offset_of!` assertions sesuai ABI Microsoft x64).
- Penempatan fungsi baru di sub-file existing vs file baru di dalam folder DLL kanonik (`AGENTS.md` §10) untuk menjaga setiap file `<= 600` (soft) / `<= 1.000` baris produksi (hard).
