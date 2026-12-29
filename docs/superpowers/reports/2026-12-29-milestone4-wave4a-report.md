<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Milestone 4 Wave 4A — Diagnostik Loader, Forwarding API-Set/`kernelbase`, PE Jumbo `.pdata`, & Triage Boot Live `StarRail.exe`

**Tanggal:** 2026-12-29  
**Rentang commit:** `c085baa..HEAD` (branch `main`, dasar spek M4 `c085baa`)  
**Status Wave 4A:** Infrastruktur & diagnostik **SELESAI**; blocker lama `unityplayer.dll+0x1ada129`, `UnityCrashHandler64.exe+0x5c929`, `gameassembly.dll+0x3fa18ff`, dan bottleneck `HeapAlloc`/`HeapFree` **TERTEMBUS**. Batas live baru berada di `[UNHANDLED] exception 0xE06D7363` tepat setelah `[STUB] kernel32.dll!GetFileInformationByHandleEx` & `RtlCaptureStackBackTrace` (jendela DX11 Wayland & panggilan SCM/`DeviceIoControl` `mhypbase.dll` belum tercapai dalam batas 2 iterasi TDD Wave 4A).

## 1. Ringkasan Perubahan

| Task | Commit | Ringkasan |
|---|---|---|
| Task 1 | `b4218a5` | `portable-executable`: `validate_exception_directory_bounds` zero-alloc (dipakai ulang oleh `parse_exception_directory`). `windows-runtime`: `LoaderTraceMode`, perluasan `SymbolRegistry::canonicalize_library_name` (`kernelbase.dll`/`api-ms-win-core-*` → `kernel32.dll`, `api-ms-win-security-*` → `advapi32.dll`, `ext-ms-win-ntuser-*` → `user32.dll`), serta `SymbolRegistry::wave_four_a()` (**890 nama + 78 ordinal**, menambah `advapi32.dll!SystemFunction036` & `user32.dll!PeekMessageW`). |
| Task 2 | `6e2ba28` | `linux-host`: `advapi32_system_function_036` (ABI 2 argumen `sys_getrandom`), forwarding API-set/`kernelbase` di `ModuleLoader`, binary search zero-copy `.pdata` langsung di memori terpetakan (tanpa salinan heap ~28 MB+ pada `GameAssembly.dll`), `module_name_for_handle`, dan pelacakan `[LOAD-MISS]`/`[PROC-MISS]` aman ordinal. |
| Task 3 | `2f24138` | `executable-runner` & `wayland-runner`: flag generik `--trace-loader` (ikut diteruskan ke proses anak) & `SymbolRegistry::wave_four_a()` pada `inspect`. Fixture PE64 `fixtures/windows-m4/wave4a_loader_forward_test.exe` dan test E2E `wave_four_a_loader_forwarding_and_trace_loader_passes_e2e`. |
| Task 4 | *(commit ini)* | Perbaikan live triage (2 iterasi TDD): (1) `ole32.dll!CoGetContextToken` mengembalikan `CO_E_NOTINITIALIZED` (`0x800401F0`) dan `0` alih-alih memalsukan pointer `1`, plus `PEB->ProcessParameters` non-null di offset `+0x20` (`RtlUserProcessParameters` minimal di halaman PEB yang sama); (2) `ProcessHeapPool` (`#![no_std]`, bebas `alloc`/`libc`, slab freelist `O(1)` 10 kelas `32 B..16 KiB` + chunk `256 KiB` + blok besar `mmap`) menggantikan `heap_blocks` `O(N)` dan `mmap`/`munmap` per-alokasi; `win64_heap_free` ditandai `pub unsafe extern "win64"`. |

## 2. Hasil Verifikasi Kualitas

| Gerbang | Hasil |
|---|---|
| `cargo build --release --workspace` | PASS (`win64-runner` statis **916K**, `win64-wayland-runner` **2.1M**) |
| `readelf -d target/release/win64-runner` | `Disana tidak ada daerah dinamis dalam berkas ini.` (100% statis) |
| `cargo test --workspace` | **240/240 PASS** (`executable-runner` 26, `linux-host` 92, `portable-executable` 22, `wayland-runner` 38, `windows-runtime` 62; 0 gagal) |
| `cargo +nightly miri test -p portable-executable -p windows-runtime` | **84/84 PASS** (`portable-executable` 22/22 dalam 5.03s, `windows-runtime` 62/62 dalam 442.60s; 0 UB) |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warning) |
| Audit `#[allow(...)]` / `#![allow(...)]` di `crates/` | **0** |
| Audit `.unwrap()` / `.expect()` di 4 crate inti | **0** |
| Audit `std::` / `libc::` / library grafis di 4 crate inti | **0** (13 kecocokan grep hanya komentar/doc/string test `vulkan-1.dll`) |
| Audit kebocoran `dolphin`/`shadow` (`crates/` + `fixtures/windows-m4/`) | **0** (6 kecocokan grep hanya assertion negatif `!lowered.contains(...)`) |
| Proses zombie pasca uji live | **0** (`NONE`) |

## 3. Kronologi Uji Boot Live `StarRail.exe` (dengan DXVK v3.2.1 & `--trace-loader`)

Konfigurasi: `WIN64_PARENT_PROCESS=steam.exe BLOCK_FIRST_REQ=1 STUB_WINTRUST=1 --drive=D=/mnt/SSD_Data/GAME/HSR --trace-loader --trace-module=dxgi,d3d11,advapi32,wintrust,ws2_32,winhttp`, DXVK v3.2.1 `dxgi.dll` + `d3d11.dll` disalin ke prefix sementara `/tmp/hsr_m4_prefix` (dibersihkan setelah uji).

1. **Run awal (15s, pasca Task 3):** `RC=139` — **Tembus `unityplayer.dll+0x1ada129`!** `UnityCrashHandler64.exe` mencetak `Found 0 potential reports: Done.` lalu crash di `D:\UnityCrashHandler64.exe+0x5c929` (`si_addr=0x8`, membaca `PEB->ProcessParameters->Flags` pada `[peb+0x20]+0x8`). `GameAssembly.dll` (563 MB) berhasil dimuat dengan zero-copy `.pdata` lalu crash di `gameassembly.dll+0x3fa18ff` (`rcx=0x1`, memanggil `QueryInterface` pada token `1` palsu dari `ole32.dll!CoGetContextToken`).
2. **Iterasi 1 (15s → 60s, pasca `CoGetContextToken` + `PEB->ProcessParameters`):** `RC=124` (0 `[CRASH]` selama 60 detik penuh!). Trace 12s `--trace-symbols` menemukan **1.633.939** panggilan API yang 100% di akhir log didominasi pasangan `HeapAlloc` → `HeapFree` (`mmap`/`munmap` per alokasi + pemindaian linear `heap_blocks` `O(N)`).
3. **Iterasi 2 (15s, pasca `ProcessHeapPool` slab freelist `O(1)`):** `RC=1` dalam hitungan detik (percepatan >100×) — langsung melewati seluruh inisialisasi awal menuju `[STUB] kernel32.dll!GetFileInformationByHandleEx`, `[STUB] kernel32.dll!RtlCaptureStackBackTrace`, dan berakhir di `[UNHANDLED] exception 0xE06D7363 at 0x7FB41A6A71AC` (exception C++ MSVC).

### 3.1 Daftar Exact `[LOAD-MISS]` (dari run Iterasi 2)
- `api-ms-win-appmodel-runtime-l1-1-2`

### 3.2 Daftar Exact `[PROC-MISS]` (unik, dari run Iterasi 2)
- `kernel32.dll`: `FlsGetValue2`, `GetSystemTimePreciseAsFileTime`, `GetTempPath2W`, `SetThreadStackGuarantee` *(stubbed)*, `RoInitialize`, `RoUninitialize`, `RoGetActivationFactory`, `RoActivateInstance`, `RoGetAgileReference`, `WindowsCompareStringOrdinal`, `WindowsCreateString`, `WindowsCreateStringReference`, `WindowsDeleteString`, `WindowsDuplicateString`, `WindowsGetStringRawBuffer`, `GetCurrentPackageId`, `EnumSystemLocalesEx`, `GetDateFormatEx`, `GetTimeFormatEx`, `IsValidLocaleName`, `LCIDToLocaleName`, `LocaleNameToLCID`, `SetThreadDescription`
- `ntdll.dll`: `NtDelayExecution`
- `winmm.dll`: `timeGetDevCaps`
- `ole32.dll`: `CoGetApartmentType`

### 3.3 Daftar Exact `[STUB]` (dari run Iterasi 2)
- `kernel32.dll!SetThreadStackGuarantee` (returning `0x0`)
- `advapi32.dll!OpenProcessToken` (returning `0x0`)
- `crypt32.dll!CryptQueryObject` (returning `0x0`)
- `kernel32.dll!GetLocaleInfoEx` (returning `0x0`)
- `kernel32.dll!K32GetModuleInformation` (returning `0x0`)
- `kernel32.dll!GetFileInformationByHandleEx` (returning `0x0`)
- `kernel32.dll!RtlCaptureStackBackTrace` (returning `0x0`)

### 3.4 Catatan Jejak SCM / `DeviceIoControl` (`mhypbase.dll`) untuk Wave 4B
Pada batas Wave 4A ini (`[UNHANDLED] exception 0xE06D7363`), eksekusi `StarRail.exe` **belum** memanggil `dxgi.dll`/`d3d11.dll` maupun `mhypbase.dll` (`OpenSCManagerW`/`CreateServiceW`/`StartServiceW`/`DeviceIoControl`). Oleh karena itu Wave 4B dimulai dari:
1. Menutup `GetFileInformationByHandleEx`, `GetLocaleInfoEx`/`K32GetModuleInformation`, serta memastikan dispatch exception C++ `0xE06D7363` (`.pdata` / `RtlUnwindEx` / `EXCEPTION_EXECUTE_HANDLER`) berjalan penuh sampai `mhypbase.dll` dan DX11 Wayland terpanggil.
2. Begitu `mhypbase.dll` aktif, menangkap jejak empiris SCM + `DeviceIoControl` sebagai input kontrak `ServiceTable` & `DeviceNamespace` (`DriverMode::Safe`).
