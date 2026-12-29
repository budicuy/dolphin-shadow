<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Milestone 4 Wave 4B — Frame-Based x64 SEH/C++ Unwind, Virtual SCM (`ServiceTable`), `DeviceNamespace`, & Verifikasi Live `StarRail.exe`

**Tanggal:** 2026-12-29  
**Rentang commit:** `3a4170a..HEAD` (branch `main`, dasar pasca Wave 4A `3a4170a`)  
**Status Wave 4B:** Infrastruktur Virtual SCM (`ServiceTable`), `DeviceNamespace`, mode generik `--driver-mode=safe|host`, promosi 3 API `kernel32.dll`, dan frame-based x64 SEH/C++ unwind (`RaiseException` → `RtlVirtualUnwind` → `RtlUnwindEx`) **SELESAI & TERUJI E2E**. Uji live `StarRail.exe` **menembus** seluruh blocker Wave 4A (`GetFileInformationByHandleEx`, `GetLocaleInfoEx`, `K32GetModuleInformation`, `[UNHANDLED] exception 0xE06D7363`) hingga memasuki fase `EventRegister` / IL2CPP GC (`SuspendThread` + `GetThreadContext`) dan `MessageBoxA`. Jendela DX11 Wayland serta panggilan `[SCM]`/`[DEVIO]` dari `mhypbase.dll` belum tercapai; batas 1A **belum terpicu** (masih murni user-space sebelum `mhypbase.dll`).

## 1. Ringkasan Perubahan

| Task | Commit | Ringkasan |
|---|---|---|
| Task 1 | `1e1d768` | `windows-runtime` (`#![no_std]`, Miri-verified): `service_table.rs` (`ServiceTable`, `ServiceManagerHandle`/`ServiceHandle` ber-tag `0x534D`/`0x5356`, deferred `DeleteService`, `ServiceStatusLayout` 28B & `ServiceStatusProcessLayout` 36B), `device_namespace.rs` (`DeviceNamespace`, `DeviceId`, `parse_device_path` aman dari drive extended & traversal), `DriverMode { Safe, Host }` + `parse_driver_mode`, `HandleEntry::VirtualDevice(DeviceId)`, serta `parse_unwind_handler` & `DispatcherContext` (80B). |
| Task 2 | `a9ce4f9` | `linux-host`: `sys_fstat_info`, `module_info_for_handle`, frame-based x64 SEH/C++ unwind (`win64_rtl_virtual_unwind` mengembalikan language handler + `handler_data`, `raise_exception_impl` melintasi `.pdata` hingga 512 frame di luar lock, `win64_rtl_unwind_ex` memanggil `UNW_FLAG_UHANDLER` dengan `EXCEPTION_UNWINDING`/`EXCEPTION_TARGET_UNWIND`), dan promosi 3 stub Wave 4A (`GetFileInformationByHandleEx`, `GetLocaleInfoEx`, `K32GetModuleInformation`). |
| Task 3 | `7370168` | `linux-host` + Runners: modul `scm_device_api.rs` (11 API SCM `advapi32.dll` + log `[SCM]`, `EnumServiceStatusProcessWLayout` 56B), hook `CreateFileA/W("\\.\*")` & `DeviceIoControl` + log `[DEVIO]`, serta CLI/env `--driver-mode=safe|host` (`WIN64_DRIVER_MODE`) di `win64-runner` dan `win64-wayland-runner` (juga menyalakan `loader_trace` saat `--trace-symbols` di `win64-runner`). |
| Task 4 | `fd79f53` | Fixture PE64 `fixtures/windows-m4/wave4b_seh_scm_devio_test.exe` (dengan `.pdata` `TerminateHandler` + `ExceptionHandler` asli dari file-scope `.seh_proc`), `advapi32_m4.def`, serta E2E `wave_four_b_seh_scm_and_device_io_passes_e2e` dan `wave_four_b_cli_rejects_invalid_driver_mode`. |
| Task 5 | *(commit ini)* | Instrumentasi diagnostik `user32.dll!MessageBoxA/W` (`[MSGBOX] "<title>": "<text>"`, mengganti 2 stub lama di `wayland-runner`) + uji live `StarRail.exe` 15s/60s dan dokumentasi hasil empiris. |

## 2. Hasil Verifikasi Kualitas

| Gerbang | Hasil |
|---|---|
| `cargo build --release --workspace` | PASS (`win64-runner` statis **963K**, `win64-wayland-runner` **2.2M**) |
| `readelf -d target/release/win64-runner` | `Disana tidak ada daerah dinamis dalam berkas ini.` (100% statis) |
| `cargo test --workspace` | **252/252 PASS** (`executable-runner` 28, `linux-host` 97, `portable-executable` 22, `wayland-runner` 39, `windows-runtime` 66; 0 gagal) |
| `cargo +nightly miri test -p portable-executable -p windows-runtime` | **88/88 PASS** (`portable-executable` 22/22 dalam 5.03s, `windows-runtime` 66/66 dalam 443.09s; 0 UB) |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warning) |
| Audit `#[allow(...)]` / `#![allow(...)]` di `crates/` | **0** |
| Audit `.unwrap()` / `.expect()` di 4 crate inti | **0** |
| Audit kebocoran `dolphin`/`shadow` (`crates/` + `fixtures/windows-m4/`) | **0** (6 kecocokan grep hanya assertion negatif `!lowered.contains(...)`) |
| Proses zombie pasca uji live | **0** (`NONE`) |

## 3. Kronologi Uji Live `StarRail.exe` (`--driver-mode=safe` + DXVK v3.2.1 + `--trace-loader`)

1. **Run awal (15s, pasca Task 4):** `RC=139` — **Tembus** `[STUB] GetFileInformationByHandleEx`, `[STUB] GetLocaleInfoEx`, `[STUB] K32GetModuleInformation`, dan **`[UNHANDLED] exception 0xE06D7363`!** Muncul `[PROC-MISS] GetProcAddress(advapi32.dll, "EventRegister")` diikuti `[CRASH] SIGSEGV at unknown+0x0 (si_addr=0x0)`.
2. **Trace `--trace-module=advapi32,kernel32` (15s):** Pergeseran timing lintas thread membuat eksekusi melaju lebih jauh ke pemanggilan berulang `kernel32.dll!SuspendThread` + `kernel32.dll!GetThreadContext` (pola GC/IL2CPP), lalu `[STUB] user32.dll!MessageBoxA`, `ExitProcess(0xffffffff)`, dan teardown `FlsFree`/`DeleteCriticalSection`/`FreeLibrary`.
3. **Iterasi 1 (`MessageBoxA/W` logging) & run 60s (`--trace-loader --trace-module=dxgi,d3d11,advapi32,wintrust,ws2_32,winhttp`):** `RC=139`, reproduksi stabil di `[PROC-MISS] GetProcAddress(advapi32.dll, "EventRegister")` → `[CRASH] SIGSEGV at unknown+0x0 (si_addr=0x0)`. Saat dijalankan dengan `--trace-module=advapi32,kernel32`, perilaku bersifat nondeterministik antara `SIGSEGV at unknown+0x0` dan loop `SuspendThread`/`GetThreadContext` → `MessageBoxA`.

### 3.1 Daftar Exact `[LOAD-MISS]` & `[PROC-MISS]` Baru di Wave 4B
- **`[LOAD-MISS]`:** `api-ms-win-appmodel-runtime-l1-1-2` (sama dengan Wave 4A)
- **`[PROC-MISS]` baru:** `advapi32.dll!EventRegister` (sisa 25 nama sama dengan laporan Wave 4A)
- **`[STUB]` baru yang terpanggil:** `kernel32.dll!SuspendThread`, `kernel32.dll!GetThreadContext`, `user32.dll!MessageBoxA` (sebelum dilengkapi logging)
- **`[SCM]` / `[DEVIO]`:** `0` panggilan (karena `mhypbase.dll` belum tercapai pada titik boot ini).

## 4. Evaluasi Keputusan 1A (`HoYoKProtect.sys` / `DriverMode::Safe` vs `Host`)

- **Status 1A:** **BELUM TERPICU.** `StarRail.exe` berhenti di lapisan user-space (`advapi32.dll!EventRegister` / IL2CPP `SuspendThread` + `GetThreadContext`) sebelum `mhypbase.dll` memanggil `OpenSCManagerW`/`CreateServiceW`/`StartServiceW` maupun `DeviceIoControl`.
- Oleh karena itu **tidak ada alasan** untuk mengaktifkan `DriverMode::Host` atau mengeskalasi emulasi kernel `ntoskrnl.exe` ke Milestone 5 pada titik ini.

## 5. Arah Lanjutan (Awal Wave 4C / Tindak Lanjut Boot)
1. Tambahkan `advapi32.dll!EventRegister`/`EventUnregister`/`EventWrite` (traced stub aman mengembalikan `0` / `ERROR_SUCCESS`) dan lacak pemanggil `unknown+0x0` (periksa `r11`/return address di stack saat `SIGSEGV`) untuk menghilangkan crash nondeterministik pasca-`RtlCaptureStackBackTrace`.
2. Evaluasi `SuspendThread`/`ResumeThread`/`GetThreadContext` nyata (minimal berbasis sinyal `SIGUSR2` atau `tkill` + `ucontext` untuk thread guest) agar IL2CPP/Boehm GC tidak gagal memanggil `MessageBoxA`.
3. Begitu `StarRail.exe` mencapai jendela DX11 Wayland & `mhypbase.dll`, gunakan Virtual SCM (`[SCM]`) dan `DeviceNamespace` (`[DEVIO]`) yang sudah terverifikasi E2E di Wave 4B ini untuk menyelaraskan respons `DriverMode::Safe` secara empiris.
