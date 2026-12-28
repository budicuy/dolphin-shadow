<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Verifikasi Milestone 3 Wave 3C — XInput (`evdev`), Wayland Pointer Lock, & Uji Boot Live `StarRail.exe`

**Tanggal:** 2026-12-29
**Branch:** `main`
**Baseline:** `6056bab` (Wave 3B selesai & lulus review)
**Spec:** [2026-12-29-milestone3-starrail-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone3-starrail-design.md)

## 1. Ringkasan Pencapaian

Wave 3C menambahkan:
1. **`windows-runtime` (`45113b5`):** `xinput_types.rs` (`XInputGamepadLayout` 12B, `XInputStateLayout` 16B, `XInputVibrationLayout` 4B, `XInputCapabilitiesLayout` 20B, `XInputBatteryInfoLayout` 2B, `EvdevAxisRange`, `AxisPolarity`, `GuideButtonMask`, `GamepadButtonState`, normalisasi sumbu `i64` anti-overflow `i32::MIN`), `RawMouseEvent` & `RawMouseQueue` inline-first di `window_types.rs`, serta `SymbolRegistry::wave_three_c()` (**888 simbol bernama + 78 ordinal**).
2. **`linux-host` (`0949317`):** 6 simbol OS tersisa yang menutup seluruh impor `AkSoundEngine.dll` dan `XInputInterface64.dll` (`SetThreadAffinityMask`, `SetHandleCount`, `HeapSetInformation`, `GetVersion`, `HeapDestroy`, dan `SetupDiGetDeviceInstanceIdW`).
3. **`wayland-runner` (`eca0d68`):** Builtin `xinput1_4.dll` (`0xFFFF_0000_0000_001D`) beserta alias `xinput1_3.dll` dan `xinput9_1_0.dll`, membaca Linux `/dev/input/event*` (`evdev`) + `FF_RUMBLE`, dukungan ordinal `#2/#3/#4/#5/#7/#100` (`XInputGetStateEx` dengan bit Guide `0x0400`), dan pembersihan slot otomatis saat `ENODEV`/`EIO` atau `EACCES`.
4. **`wayland-runner` (`4bbebc0`):** Tabel protokol Wayland `relative-pointer-unstable-v1` dan `pointer-constraints-unstable-v1` terverifikasi XML sistem (`zwp_relative_pointer_manager_v1`, `zwp_relative_pointer_v1`, `zwp_pointer_constraints_v1`, `zwp_locked_pointer_v1`), `lock_pointer`/`unlock_pointer`, auto-unlock pada `FocusLost` dan `DestroyWindow`, `ClipCursor`, `RegisterRawInputDevices`, `GetRawInputData` (`RawInputMouseLayout` 48B), `ShowCursor`, alias `PeekMessageW`, dan null-termination `wsprintfW`.
5. **Wiring, Fixture PE64, & Triage Boot Live `StarRail.exe`:** `wave3c_xinput_pointer_test.exe`, uji E2E `vulkan-1.dll` builtin-over-disk, dan 3 perbaikan runtime hasil diagnosa langsung `StarRail.exe` (dengan TDD RED→GREEN):
   - `VirtualProtect` pada halaman image PE termuat (`module_loader.get_module_handle_by_address`) — mencegah `__fastfail(7)` di CRT startup `StarRail.exe+0x160c`.
   - Pencarian DLL saudara di direktori executable utama (`ModuleLoader::set_exe_directory`) — memungkinkan `StarRail.exe` pada drive `D:\` memuat `UnityPlayer.dll` (39,8 MB) secara langsung di mode thin prefix.
   - Promosi `kernel32.dll!HeapSize` dari stub ke implementasi nyata berbasis `state.heap_blocks`.

## 2. Verifikasi Gerbang Kualitas

| Gerbang | Hasil |
|---|---|
| `cargo test --workspace` | **227/227 PASS** (`executable-runner` E2E 25, `linux-host` 84, `portable-executable` 21, `wayland-runner` 37, `windows-runtime` 60) |
| `cargo +nightly miri test -p portable-executable -p windows-runtime` | **81/81 PASS** (`portable-executable` 21, `windows-runtime` 60) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **0 warning** |
| `win64-runner` statis (`readelf -d`) | **918K** (`939.448` byte), nol daerah dinamis (`Disana tidak ada daerah dinamis dalam berkas ini`) |
| `win64-wayland-runner` release | **2.2M** |
| Audit statis `AGENTS.md` | 0 `#[allow]`/`#![allow]`, 0 `.unwrap()`/`.expect()` di 4 crate inti, 0 kebocoran `dolphin`/`shadow` di luar header copyright, negative assertions (`diagnostics.rs`, `end_to_end.rs`), dan komentar baris 2 skrip build fixture (`build_m{2,3}_fixtures.sh`), 0 dependensi `libc`/grafis di 4 crate inti |

## 3. Audit `inspect` Biner Honkai: Star Rail (Read-Only)

| Biner | Hasil `win64-wayland-runner inspect` |
|---|---|
| `StarRail.exe` | **73 ready, 1 missing** (hanya `UnityPlayer.dll!UnityMain`, **0 missing OS**) |
| `UnityPlayer.dll` | **602 ready, 0 missing** |
| `GameAssembly.dll` | **320 ready, 0 missing** |
| `mhypbase.dll` | **448 ready, 1 missing** (hanya `dxgi.dll!CreateDXGIFactory`, **0 missing OS**) |
| `StarRail_Data/Plugins/x86_64/AkSoundEngine.dll` | **114 ready, 0 missing** |
| `StarRail_Data/Plugins/x86_64/XInputInterface64.dll` | **66 ready, 0 missing** |

## 4. Hasil Uji Boot Live `StarRail.exe` (Staged 15 Detik)

Uji dijalankan dengan prefix sementara `/tmp/hsr_m3_prefix` (DXVK v3.2.1 `dxgi.dll` + `d3d11.dll` disalin sementara, tidak di-commit), flag `WIN64_PARENT_PROCESS=steam.exe BLOCK_FIRST_REQ=1 STUB_WINTRUST=1 --drive=D=/mnt/SSD_Data/GAME/HSR`:

1. **Run awal:** `RC=139`, `[CRASH] SIGSEGV at D:\StarRail.exe+0x160c` (`int $0x29`, `__fastfail(7)`) tepat setelah `VirtualProtect -> 0x0`.
2. **Setelah perbaikan `VirtualProtect` halaman image PE:** `RC=127`, `[MISSING] UnityPlayer.dll!UnityMain (called from 0x1400011f2)` — CRT `StarRail.exe` lulus penuh.
3. **Setelah penambahan `ModuleLoader::set_exe_directory`:** `StarRail.exe` berhasil memuat `UnityPlayer.dll` (39,8 MB) dan mengeksekusi **5.123 panggilan API Win64** (`InitializeCriticalSection`, `QueryPerformanceCounter`, `SRWLock`, `WakeAllConditionVariable`, `VirtualProtect -> 0x1`, `TlsAlloc`, `FlsAlloc/Get/Set`, `WideCharToMultiByte`, `LoadLibraryW`), lalu berhenti di `[CRASH] SIGSEGV at unityplayer.dll+0x1ada129` (`int $0x29`, `__fastfail(7)`) setelah 6 panggilan `[STUB] kernel32.dll!HeapSize`.
4. **Setelah promosi `kernel32.dll!HeapSize`:** seluruh 6 peringatan `[STUB] kernel32.dll!HeapSize` hilang bersih; `UnityPlayer.dll` masih berhenti di `unityplayer.dll+0x1ada129` (`__fastfail(7)` dengan `rcx=7`, `r14=0x180000000`) setelah `LoadLibraryW(advapi32.dll) -> 0xffff000000000003` diikuti `GetProcAddress -> 0x0` (kandidat kuat: `SystemFunction036` / `RtlGenRandom` atau API probe runtime lain di `UnityPlayer.dll` `DllMain`).

Prefix `/tmp/hsr_m3_prefix` dan seluruh berkas log sementara di `/tmp/` sudah dibersihkan; tidak ada proses zombie tertinggal.

## 5. Status Pencapaian vs Batas 1A & Langkah Berikutnya (M3.5 / M4)

- **Status Milestone 3:** **TERBUKA (OPEN — kriteria lulus 1A belum terpenuhi).** Infrastruktur Wave 3C, audit simbol (`0 missing OS`), Miri, Clippy, fixture E2E Wave 3C (`xinput*`, `#100`, `vulkan-1.dll` override, raw input & pointer lock), dan muat-eksekusi live `UnityPlayer.dll` (5.123 panggilan Win64) sudah berhasil. Namun, presentasi frame DX11 / layar judul `StarRail.exe` di Wayland belum tercapai.
- **Blocker aktual menuju presentasi frame DX11 `StarRail.exe` / layar judul:**
  1. `UnityPlayer.dll` masih mengakhiri inisialisasi dengan `__fastfail(7)` di `unityplayer.dll+0x1ada129` tepat setelah `LoadLibraryW(advapi32.dll)` + `GetProcAddress -> 0x0` dan dua panggilan `VirtualProtect -> 0x1`. Langkah diagnostik pertama di iterasi berikutnya: cetak nama argumen `LoadLibraryW` / `GetProcAddress` pada kegagalan (`0x0`) dan cek `DllMain` `UnityPlayer.dll`.
  2. Setelah `UnityPlayer.dll` melewati `DllMain` → `UnityMain`, iterasi berikutnya akan menguji inisialisasi `dxgi.dll`/`d3d11.dll` DXVK, `GameAssembly.dll`, `AkSoundEngine.dll`, `XInputInterface64.dll`, dan menentukan apakah login berhenti di `zf_cef.dll` atau `HoYoKProtect.sys` (target M4).
