# Laporan Audit Kesiapan DXVK — Akhir Milestone 1 (Wave 1C)

> **Tanggal:** 2026-12-29
> **Binary:** `target/release/win64-runner` (`348K`, ELF 64-bit x86-64 statis murni, nol `libc`/`libstd`, nol dynamic section)
> **Sumber DLL Audit:** `/home/budicuy/Faugus/stella-sora/drive_c/windows/system32/{dxgi.dll,d3d11.dll}` (DXVK Windows asli, read-only)
> **Total Simbol Host M1:** **104 simbol** (`WAVE_ONE_C_SYMBOLS`: `kernel32.dll` + `msvcrt.dll` + forwarding `api-ms-win-core-*`)

---

## 1. Progres Kesiapan Impor DXVK (M0 → Wave 1C)

| DLL DXVK | Total Impor | Milestone 0 | Wave 1A | Wave 1B | **Wave 1C (Akhir M1)** | Peningkatan |
|---|---:|---:|---:|---:|---:|---:|
| **`dxgi.dll`** | 199 | `11 ready / 188 missing` | `50 ready / 149 missing` | `70 ready / 129 missing` | **`74 ready / 125 missing`** | **+63 simbol (+31,7%)** |
| **`d3d11.dll`** | 200 | `12 ready / 188 missing` | `52 ready / 148 missing` | `74 ready / 126 missing` | **`78 ready / 122 missing`** | **+66 simbol (+33,0%)** |

Kedua DLL DXVK nyata berhasil di-parse penuh oleh `win64-runner inspect` (header PE32+, `EXPORT`, `IMPORT`, `TLS`, `.pdata`, dan validasi layout) tanpa panic, error, maupun crash:
- `dxgi.dll`: `Directories: exports=5, tls=present, pdata=7653`
- `d3d11.dll`: `Directories: exports=4, tls=present, pdata=10971`

---

## 2. Rincian Status per DLL (Akhir Wave 1C)

### `dxgi.dll` (`74 ready, 125 missing`)
- **`KERNEL32.dll`:** **55 ready, 18 missing** (`75,3%`)
- **`msvcrt.dll`:** **19 ready, 56 missing** (`25,3%`)
- **`USER32.dll`:** `0 ready, 25 missing` (ditunda ke M2)
- **`GDI32.dll`:** `0 ready, 13 missing` (ditunda ke M2)
- **`ADVAPI32.dll`:** `0 ready, 6 missing` (ditunda ke M2)
- **`SETUPAPI.dll`:** `0 ready, 4 missing` (ditunda ke M2)
- **`VERSION.dll`:** `0 ready, 3 missing` (ditunda ke M2)

### `d3d11.dll` (`78 ready, 122 missing`)
- **`KERNEL32.dll`:** **59 ready, 17 missing** (`77,6%`)
- **`msvcrt.dll`:** **19 ready, 53 missing** (`26,8%`)
- **`USER32.dll`:** `0 ready, 21 missing` (ditunda ke M2)
- **`GDI32.dll`:** `0 ready, 21 missing` (ditunda ke M2)
- **`ADVAPI32.dll`:** `0 ready, 5 missing` (ditunda ke M2)
- **`SETUPAPI.dll`:** `0 ready, 4 missing` (ditunda ke M2)
- **`dxgi.dll`:** `0 ready, 1 missing` (`CreateDXGIFactory1` — akan dimuat lewat `ModuleLoader` multi-DLL M1 ketika kedua DLL DXVK hadir bersama di prefix M2)

---

## 3. Daftar Simbol Sisa yang Dibutuhkan di Milestone 2

### A. `KERNEL32.dll` (sisa 18 di `dxgi.dll`, 17 di `d3d11.dll`)
- **Bersama di keduanya:** `FormatMessageA`, `GetSystemInfo`, `GetSystemTimeAsFileTime`, `GetTimeZoneInformation`, `IsDBCSLeadByteEx`, `LocalFree`, `ResumeThread`, **`RtlUnwindEx`**, `SetThreadPriority`, `SleepConditionVariableCS`, `SwitchToThread`, `TryEnterCriticalSection`, `WaitForSingleObjectEx`, `WideCharToMultiByte`.
- **Khusus `dxgi.dll`:** `DeleteFileW`, `GetModuleFileNameA`, `GetTempFileNameW`, `GetTempPathW`.
- **Khusus `d3d11.dll`:** `DeviceIoControl`, `GetSystemDirectoryA`, `ProcessIdToSessionId`.

### B. `msvcrt.dll` (sisa 56 di `dxgi.dll`, 53 di `d3d11.dll`)
- **Fungsi memori/string dasar (mudah & `#![no_std]` murni):** `memchr`, `memcmp`, `memcpy`, `memmove`, `memset`, `strchr`, `strcmp`, `strlen`, `strncmp`, `strncpy`, `strtoul`, `_strtoui64`, `wcscmp`, `wcslen`, `towlower`, `towupper`.
- **File I/O & descriptor:** `__iob_func`, `_fdopen`, `_filelengthi64`, `_fileno`, `_get_osfhandle`, `_lseeki64`, `_read`, `_write`, `_wfopen_s`, `fgetpos`, `fputc`, `fputs`, `fputwc`, `fseek`, `fsetpos`, `ftell`, `fwprintf`, `getc`, `getwc`, `putc`, `putwc`, `setvbuf`, `ungetc`, `ungetwc`, `vfprintf`.
- **Locale/CRT init/env:** `___lc_codepage_func`, `___mb_cur_max_func`, `__setusermatherr`, `_amsg_exit`, `getenv`, `iswctype`, `ldexp`, `localeconv`, `setlocale`, `strcoll`, `strerror`, `strftime`, `strxfrm`, `wcscoll`, `wcsftime`, `wcsxfrm`.

*(Catatan: pada `dxgi.dll` dan `d3d11.dll`, simbol `_fileno` tercatat muncul dua kali pada tabel impor asli.)*

### C. DLL Sistem Grafis & Windows (Ditunda ke M2 sesuai Spec M1)
- **`USER32.dll` (25 simbol):** pembuatan jendela Wayland (`CreateWindowExW`, `RegisterClassExW`, `DestroyWindow`, `DefWindowProcW`, `IsWindow`, `GetClientRect`, `GetWindowRect`, `AdjustWindowRectEx`, `MoveWindow`, `OffsetRect`, `SetRect`, `SetWindowPos`, `GetWindowLongW`, `GetWindowLongPtrA`, `SetWindowLongW`, `GetForegroundWindow`, `GetMenu`) & enumerasi monitor/display (`EnumDisplayMonitors`, `EnumDisplaySettingsW`, `GetMonitorInfoW`, `MonitorFromPoint`, `ChangeDisplaySettingsExW`, `GetDisplayConfigBufferSizes`, `QueryDisplayConfig`, `DisplayConfigGetDeviceInfo`).
- **`GDI32.dll` (21 simbol):** `CreateCompatibleDC`, `DeleteDC`, serta 19 stub/implementasi `D3DKMT*`.
- **`ADVAPI32.dll` (6 simbol):** `AllocateLocallyUniqueId`, `RegCloseKey`, `RegNotifyChangeKeyValue`, `RegOpenKeyExA`, `RegQueryValueExA`, `RegQueryValueExW`.
- **`SETUPAPI.dll` (4 simbol):** `SetupDiEnumDeviceInterfaces`, `SetupDiGetClassDevsW`, `SetupDiGetDeviceInterfaceDetailW`, `SetupDiOpenDevRegKey`.
- **`VERSION.dll` (3 simbol):** `GetFileVersionInfoA`, `GetFileVersionInfoSizeA`, `VerQueryValueA`.

---

## 4. Bukti Verifikasi Milestone 1 (Wave 1C)

| Gerbang | Hasil |
|---|---|
| `cargo test --workspace` | **121/121 PASS** (`portable-executable` 21, `windows-runtime` 37, `linux-host` 47, `executable-runner` E2E 16) |
| `cargo +nightly miri test -p portable-executable -p windows-runtime` | **58/58 PASS** (0 UB, 0 leak, 0 pelanggaran strict provenance) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **0 warning** |
| Audit statis `AGENTS.md` | **0 `#[allow(...)]`**, **0 `.unwrap()`/`.expect()`**, **0 `dolphin`/`shadow`** di luar header copyright & 3 asersi negatif di test, **100% header `.rs` sesuai** |
| Binary release `win64-runner` | **`348K`**, ELF 64-bit statis murni, `readelf -d`: nol dynamic section |
| Fixture PE64 Wave 1C (`seh_unwind_test.exe`) | PASS (`PASS PDATA_LOOKUP`, `PASS VIRTUAL_UNWIND`, `PASS VEH_RAISE` dengan verifikasi caller `RIP` + self-remove reentrancy + `TlsGetValue` di dalam callback, `SEH_UNWIND_OK`, exit `0`) |
| Hook `EXTERNAL_WINDOWS_PE_PATH` | Teruji lulus (skip bersih bila tidak diset; tidak meng-commit binary eksternal berhak cipta) |

---

## 5. Catatan Transisi ke Brainstorming Milestone 2

1. **Hook `vulkan-1.dll` siap dipakai:** `ModuleLoader` M1 telah menyediakan `BuiltinModuleRegistry` sehingga M2 cukup mendaftarkan `vulkan-1.dll` sebagai modul virtual host (`VK_KHR_win32_surface` / `HWND` → `VK_KHR_wayland_surface` / `wl_surface`) tanpa merombak loader.
2. **Keputusan jembatan `libvulkan.so.1` yang wajib ditetapkan di brainstorming M2:**
   - **(a)** Proses/sidecar terpisah dengan *shared-memory ring buffer* (menjaga `win64-runner` tetap `#![no_std]` statis penuh, namun perlu protokol sinkronisasi ring buffer Vulkan).
   - **(b)** Binary runner grafis terpisah yang memanggil `libvulkan.so.1` *in-process* (nol latensi IPC untuk game DX11/DX12, sementara 4 crate inti tetap `#![no_std]` tanpa `libc` dan lulus Miri).
3. **Prioritas cepat menuju segitiga DX11 pertama di M2:**
   - Lengkapi 17–18 simbol `KERNEL32.dll` tersisa (termasuk `RtlUnwindEx` bila exception C++ DXVK terpicu) & subset `msvcrt.dll` memori/string/stdio.
   - Tambahkan modul builtin minimal `USER32.dll` (jendela Wayland murni tanpa X11), `GDI32.dll`, `ADVAPI32.dll`, `SETUPAPI.dll`, `VERSION.dll`.
   - Hubungkan `vulkan-1.dll` shim dan muat `dxgi.dll` + `d3d11.dll` DXVK asli untuk merender frame segitiga DX11 pertama di Wayland.
