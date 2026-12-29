<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Milestone 5 Wave 5B — Penuntasan Kelompok Chromium/CEF (484 Simbol OS = 464 Bernama + 20 Ordinal) & Gerbang `0 Missing` OS pada 39 Plugin HSR + `ZFGameBrowser.exe` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup seluruh **484 simbol Win32 OS unik** yang tersisa pada kelompok Chromium/CEF (**464 bernama + 20 ordinal** melintasi 20 modul tipis baru `0x2B..0x3E` dan 17 modul eksisting), memperbaiki penanganan ekstensi `.drv` di `ModuleLoader`, serta meluluskan gerbang E2E **`0 missing` OS pada seluruh 41 biner HSR** (seluruh **39 plugin DLL** + `StarRail.exe` + `ZFGameBrowser.exe`).

**Architecture:** `wave5b_symbols.rs` (464 bernama + 20 ordinal) dan `SymbolRegistry::wave_five_b()` (**1.713 simbol bernama + 110 ordinal**) ditempatkan murni `#![no_std]` dan Miri-verified di `windows-runtime` menggunakan `pub static` dan pemeriksaan duplikat `O(n log n)`. Di `linux-host` (`#![no_std]`, nol `libc`/OpenSSL/grafis), 20 modul tipis baru (`0x2B..0x3E`, 82 bernama + 2 ordinal) ditempatkan di `cef_thin_modules_wave5b.rs`, perbaikan ekstensi `.drv` di `module_loader.rs`, dan 14 perluasan modul OS non-grafis (170 bernama + 5 ordinal) di `cef_os_wave5b.rs`. Di `wayland-runner`, 118 simbol `user32.dll` dan 94 simbol `gdi32.dll` ditempatkan di modul pendamping bersih `user32_wave5b.rs` & `gdi32_wave5b.rs`, 13 ordinal `oleaut32.dll` di `ole_com_api.rs`, dan perintah `inspect` pada kedua runner beralih ke `SymbolRegistry::wave_five_b()`.

**Tech Stack:** Rust 2024 (`#![no_std]` 4 crate inti + `std`/`dlopen` khusus `wayland-runner`), clang/lld-link freestanding PE64 fixtures, Miri nightly, Clippy `-D warnings`.

**Spec:** [2026-12-29-milestone5-full-plugins-visual-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone5-full-plugins-visual-playable-design.md)

## Global Constraints

- **Isolasi repo:** Dilarang memodifikasi atau menyalin kode dari `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`. Jangan pernah meng-commit biner berhak cipta (`StarRail.exe`, `ZFGameBrowser.exe`, DLL game, DXVK, atau redistributable Microsoft).
- **Penamaan & copyright:** Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, biner, `Cargo.toml`, komentar, atau output CLI (kecuali nama folder root dan baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` pada setiap berkas `.rs`).
- **Kualitas & keamanan Rust:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`/`.expect()` di 4 crate inti, `dead_code = "deny"`, komentar bergaya Linux kernel-doc (`# Parameters`/`# Returns`/`# Context`) pada API publik dan `// SAFETY:` tepat di atas setiap blok `unsafe`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]`, struct ABI `#[repr(C)]` fixed-width + compile-time `size_of`/`offset_of!` asserts, seluruh `extern "win64"` hanya memakai tipe fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, tanpa `usize`/`isize`), enum pengganti multi-`bool`, `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance, inline-first `[T; N]` / `SmallVec`.
- **Kemurnian 4 crate inti:** `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner` wajib tetap `#![no_std]`, bebas `std`/`libc`/OpenSSL/grafis, Miri-verified (`portable-executable` + `windows-runtime`), **NTSync-only**, dan **Wayland-only**.
- **Ketetapan Builder Check M5 untuk Wave 5B:** Seluruh 20 impor ordinal Wave 5B (`oleaut32` ×13, `shell32` ×3, `shlwapi` ×2, `uxtheme` ×1, `winspool.drv` ×1), simbol tambahan `wininet.dll` (+1) / `secur32.dll` (+8), serta API dingin CEF (printer spooler, UI Automation, ESE database, CredUI, DDE, MIDI, desktop/winstation) dimulai sebagai *traced stub* aman (dengan nilai kembalian kegagalan Win32/HRESULT yang sah dan penolan out-pointer kritis seperti `DwmIsCompositionEnabled`), sedangkan fungsi hot-path (geometri `Rect`, string `lstrcmpW`/`CharLowerW`/`PathFindExtensionW`, properti jendela `SetPropW`/`GetPropW`, `RegisterWindowMessageW`, `LCID`/locale, `WSASetEvent`, `RaiseFailFastException`) diberi implementasi nyata.

## Review Focus

1. **Penanganan ekstensi non-`.dll` (`winspool.drv`) pada `ModuleLoader`:** `ensure_dll_extension` di `crates/linux-host/src/module_loader.rs` tidak boleh mengubah `"winspool.drv"` menjadi `"winspool.drv.dll"`; baik pemuatan statis IAT, `LoadLibraryW("WINSPOOL.DRV")`, `GetModuleHandleW("winspool.drv")`, maupun `GetProcAddress` untuk simbol bernama (`OpenPrinterW`) dan ordinal (`#203`) wajib berhasil (diuji di Task 2 & Task 5).
2. **Resolusi ganda nama + ordinal pada modul builtin (`shell32.dll`, `shlwapi.dll`, `uxtheme.dll`, `winspool.drv`, `oleaut32.dll`):** `shell32.dll` (`#2, #4, #680`) dan `shlwapi.dll` (`#12, #437`) yang sebelumnya hanya mencocokkan `SymbolLookup::Name` wajib melayani `SymbolLookup::Ordinal` tanpa mematahkan simbol bernama eksisting, dan `oleaut32.dll` wajib melayani seluruh 22 ordinal (9 lama + 13 baru) tanpa bentrok (diuji di Task 1, Task 2, Task 3, Task 4, Task 5).
3. **Kontrak `noreturn` ABI & keamanan handle proses di `kernel32.dll` Wave 5B:** `RaiseFailFastException` wajib bertipe `extern "win64" fn(...) -> !` (mencetak `[STUB]` lalu memanggil `msvcrt_abort()`, tidak pernah kembali); `VirtualAllocEx`/`VirtualFreeEx`/`WriteProcessMemory` hanya boleh beroperasi pada pseudo-handle proses aktif (`u64::MAX`) dan menolak handle proses asing dengan `ERROR_ACCESS_DENIED (5)` serta pointer null secara aman (diuji di Task 3).
4. **Kontrak hot-path `user32.dll` & out-pointer aman (`dwmapi.dll`):** `EqualRect`/`InflateRect`/`IntersectRect`/`IsRectEmpty`/`SetRectEmpty` wajib aman untuk pointer null & persegi kosong; `SetPropW`/`GetPropW`/`RemovePropW` wajib mendukung baik string UTF-16LE maupun atom (`<= 0xFFFF`) per `(hwnd, key)`; `RegisterWindowMessageW` wajib mengembalikan ID deterministik di `0xC000..=0xFFFF`; `EnumDisplaySettingsExW` wajib mengembalikan `0` untuk `mode_num >= 1` (selain `ENUM_CURRENT_SETTINGS`/`ENUM_REGISTRY_SETTINGS`); dan `DwmIsCompositionEnabled` wajib menulis `0` (`FALSE`) ke `*pfEnabled` sebelum mengembalikan `S_OK (0)` (diuji di Task 2, Task 4, Task 5).
5. **Gerbang `0 missing` OS pada seluruh 41 biner HSR + efisiensi Miri `O(n log n)` & kemurnian statis `win64-runner`:** `win64-runner inspect` atas seluruh **39 plugin DLL** + `StarRail.exe` + `ZFGameBrowser.exe` wajib menyisakan **0** simbol OS hilang (hanya 72 simbol eksternal disk sah pada `zf_cef.dll`, `chrome_elf.dll`, `dxgi.dll`, `d3d11.dll`, `unityplayer.dll`); test duplikat `wave_five_b` memakai sort `O(n log n)` agar Miri tetap cepat dan lulus 100%; `win64-runner` tetap 100% statis (diuji di Task 1, Task 5, Task 6).

---

### Task 1: `windows-runtime` — `wave5b_symbols.rs` (464 Bernama + 20 Ordinal) & `SymbolRegistry::wave_five_b()` (`#![no_std]`, Miri-Verified)

**Files:**
- Create: `crates/windows-runtime/src/wave5b_symbols.rs` (464 simbol bernama dalam `pub static WAVE_FIVE_B_EXTRA_SYMBOLS` + 20 ordinal dalam `pub static WAVE_FIVE_B_ORDINALS`, dihasilkan langsung dari manifes otoritatif `win64-runner inspect`)
- Modify: `crates/windows-runtime/src/symbol_registry.rs` (tambah `SymbolId::WaveFiveB(u16)`, `SymbolId::WaveFiveBOrdinal(u16)`, `WAVE_FIVE_B_SYMBOLS` [1.713], `WAVE_FIVE_B_ALL_ORDINALS` [110], dan `SymbolRegistry::wave_five_b()`)
- Modify: `crates/windows-runtime/src/lib.rs` (deklarasi `pub mod wave5b_symbols;` & re-export `WAVE_FIVE_B_ALL_ORDINALS`, `WAVE_FIVE_B_SYMBOLS`)

**Interfaces:**
- Consumes: `SymbolEntry`, `OrdinalSymbolEntry`, `WAVE_FIVE_A_SYMBOLS` (1.249), `WAVE_FOUR_C_ALL_ORDINALS` (90)
- Produces:
  - `windows_runtime::symbol_registry::SymbolId::{WaveFiveB(u16), WaveFiveBOrdinal(u16)}`
  - `windows_runtime::WAVE_FIVE_B_SYMBOLS` (**1.713 entri bernama**: 1.249 Wave 5A + 464 Wave 5B)
  - `windows_runtime::WAVE_FIVE_B_ALL_ORDINALS` (**110 entri ordinal**: 90 Wave 4C + 20 Wave 5B: `oleaut32.dll` `#10, #16, #17, #19, #20, #26, #77, #161, #162, #185, #277, #314, #411`; `shell32.dll` `#2, #4, #680`; `shlwapi.dll` `#12, #437`; `uxtheme.dll` `#47`; `winspool.drv` `#203`)
  - `SymbolRegistry::wave_five_b() -> SymbolRegistry`

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

Tambahkan pada `crates/windows-runtime/src/symbol_registry.rs` (`mod tests`):
- `symbol_registry_wave_five_b_resolves_all_1713_named_and_110_ordinals_without_duplicates`:
  - Verifikasi `registry.entries().len() == 1713` dan `registry.ordinal_entries().len() == 110`.
  - Verifikasi sampel resolusi bernama dari seluruh 20 modul baru (`comctl32.dll!InitCommonControlsEx`, `dwmapi.dll!DwmIsCompositionEnabled`, `dwrite.dll!DWriteCreateFactory`, `esent.dll!JetInit`, `ncrypt.dll!NCryptOpenStorageProvider`, `uxtheme.dll!OpenThemeData`, `winspool.drv!OpenPrinterW`, `wtsapi32.dll!WTSFreeMemory`, dll.) dan modul perluasan (`kernel32.dll!lstrcmpW`, `user32.dll!RegisterWindowMessageW`, `gdi32.dll!CreateSolidBrush`, `shell32.dll!SHGetSpecialFolderPathW`, `winmm.dll!midiOutOpen`).
  - Verifikasi resolusi seluruh 20 ordinal baru (`oleaut32.dll` ×13, `shell32.dll` `#2, #4, #680`, `shlwapi.dll` `#12, #437`, `uxtheme.dll` `#47`, `winspool.drv` `#203`).
  - Periksa keunikan seluruh 1.713 pasangan `(library, name)` dan 110 pasangan `(library, ordinal)` memakai `alloc::vec::Vec` + `sort_unstable()` + `windows(2)` (`O(n log n)`, cepat di bawah Miri, Review Focus #5).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p windows-runtime -- symbol_registry_wave_five_b`
Expected: FAIL (belum ada `SymbolRegistry::wave_five_b`).

- [ ] **Step 3: Implementasikan `wave5b_symbols.rs` (464 bernama + 20 ordinal dari manifes otoritatif), `SymbolRegistry::wave_five_b()`, dan re-export di `lib.rs`**

- Pastikan tabel `WAVE_FIVE_B_EXTRA_SYMBOLS`, `WAVE_FIVE_B_ORDINALS`, `WAVE_FIVE_B_SYMBOLS`, dan `WAVE_FIVE_B_ALL_ORDINALS` seluruhnya `pub static` (tanpa copy besar di stack).
- Pastikan komentar kernel-doc lengkap pada fungsi publik baru.

- [ ] **Step 4: Verifikasi test, Miri tertarget, dan Clippy `windows-runtime`**

Run:
```bash
cargo test -p windows-runtime && \
cargo +nightly miri test -p windows-runtime -- symbol_registry_wave_five_b && \
cargo clippy -p windows-runtime --all-targets -- -D warnings
```
Expected: 74/74 unit test PASS, Miri PASS cepat (0 UB), Clippy 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/
git commit -m "feat(windows-runtime): add Wave 5B CEF symbol registry (1713 named + 110 ordinals)"
```

---

### Task 2: `linux-host` — Perbaikan Ekstensi `.drv` di `ModuleLoader` & 20 Modul Builtin Tipis Baru Wave 5B (`0x2B..0x3E`, 82 Bernama + 2 Ordinal)

**Files:**
- Create: `crates/linux-host/src/cef_thin_modules_wave5b.rs` (20 modul tipis: `comctl32` `0x2B`, `comdlg32` `0x2C`, `credui` `0x2D`, `cryptui` `0x2E`, `d3d9` `0x2F`, `dhcpcsvc` `0x30`, `dwmapi` `0x31`, `dwrite` `0x32`, `dxva2` `0x33`, `esent` `0x34`, `ncrypt` `0x35`, `netapi32` `0x36`, `oleacc` `0x37`, `uiautomationcore` `0x38`, `urlmon` `0x39`, `usp10` `0x3A`, `uxtheme` `0x3B` + ord `#47`, `wevtapi` `0x3C`, `winspool.drv` `0x3D` + ord `#203`, `wtsapi32` `0x3E`)
- Modify: `crates/linux-host/src/module_loader.rs` (perbaiki `ensure_dll_extension` agar mempertahankan ekstensi `.drv`/`.exe`/`.sys`/`.ocx`/`.cpl` tanpa menempelkan `.dll`)
- Modify: `crates/linux-host/src/image_loader.rs` (daftarkan seluruh 20 modul baru ke `loader.builtins_mut()`)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi `pub mod cef_thin_modules_wave5b;`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_five_b()`), `define_traced_stub!`, `StubReturnKind`
- Produces:
  - `ModuleLoader` memuat `"WINSPOOL.DRV"` / `"winspool.drv"` tanpa merusaknya menjadi `"winspool.drv.dll"` (Review Focus #1).
  - 20 konstanta `BUILTIN_*_HANDLE` (`0xFFFF_0000_0000_002B..=0xFFFF_0000_0000_003E`) + 20 fungsi `resolve_*_symbol(SymbolLookup<'_>) -> Option<VirtualAddress>` yang meresolusi tepat 82 nama + 2 ordinal (`uxtheme!#47`, `winspool.drv!#203`).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/linux-host/src/module_loader.rs`:
  - `module_loader_preserves_drv_extension_for_winspool_builtin_and_ordinal_lookup`: daftarkan `winspool.drv` dengan handle `0x2D` / `BUILTIN_WINSPOOL_HANDLE`, verifikasi `load_library("WINSPOOL.DRV", &mut ctx)`, `get_module_handle_by_name("winspool.drv")`, dan `get_proc_address(handle, SymbolLookup::Ordinal(203))` berhasil tanpa mencari `"winspool.drv.dll"` (Review Focus #1 & #2).
- `crates/linux-host/src/cef_thin_modules_wave5b.rs`:
  - `cef_thin_modules_wave5b_resolves_all_82_named_and_2_ordinals_with_safe_out_params`:
    - Verifikasi seluruh 82 simbol bernama dan 2 ordinal (`uxtheme.dll!#47`, `winspool.drv!#203`) pada `SymbolRegistry::wave_five_b()` untuk ke-20 modul meresolusi non-nol.
    - Verifikasi `dwm_is_composition_enabled(&mut enabled)` menulis `0` (`FALSE`) ke `enabled` dan mengembalikan `0` (`S_OK`), serta aman untuk pointer null (`E_INVALIDARG = 0x8007_0057`) (Review Focus #4).
    - Verifikasi `comctl32_init_common_controls_ex` mengembalikan `1` (`TRUE`), `d3d9_direct3d_create9_ex` menolkan `*pp_d3d9` dan mengembalikan `E_NOINTERFACE (0x8000_4002)`, dan `dwrite_create_factory` menolkan `*factory_out` dan mengembalikan `E_NOTIMPL (0x8000_4001)`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- module_loader_preserves_drv cef_thin_modules_wave5b_resolves`
Expected: FAIL.

- [ ] **Step 3: Implementasikan perbaikan `ensure_dll_extension`, `cef_thin_modules_wave5b.rs`, dan registrasi di `image_loader.rs`**

- Di `ensure_dll_extension(stem: &str)`: hanya tambahkan `.dll` jika `name` tidak berakhiran `.dll`, `.drv`, `.exe`, `.sys`, `.ocx`, atau `.cpl`.
- Pastikan fungsi publik dengan out-pointer penting (`DwmIsCompositionEnabled`, `Direct3DCreate9Ex`, `DWriteCreateFactory`, `DXVA2CreateDirect3DDeviceManager9`, `DXVA2CreateVideoService`, `CoInternetCreateSecurityManager`, `AccessibleObjectFromWindow`, `CreateStdAccessibleObject`, `OpenPrinterW`) menolkan out-pointer bila non-null dan mengembalikan status error/S_OK Win32 yang aman.
- Pastikan semua `extern "win64"` 100% fixed-width dan setiap fungsi publik punya dokumentasi Linux kernel-doc.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): preserve .drv extension in ModuleLoader and add 20 Wave 5B CEF thin modules"
```

---

### Task 3: `linux-host` — Perluasan 14 Modul OS Non-Grafis Wave 5B (`cef_os_wave5b.rs`: 170 Bernama + 5 Ordinal)

**Files:**
- Create: `crates/linux-host/src/cef_os_wave5b.rs` (resolver & handler untuk perluasan 14 modul eksisting: `kernel32` +78, `winmm` +20, `shell32` +19 & `#2, #4, #680`, `ws2_32` +9, `secur32` +8, `crypt32` +6, `iphlpapi` +6, `userenv` +6, `imm32` +4, `propsys` +4, `dbghelp` +3, `hid` +3, `shlwapi` +3 & `#12, #437`, `wininet` +1)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi `pub mod cef_os_wave5b;`)
- Modify: `crates/linux-host/src/kernel32_wave3a.rs` (rutekan fallback `kernel32.dll` ke `cef_os_wave5b::resolve_kernel32_wave5b_symbol`)
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (perbarui `resolve_shell32_symbol` & `resolve_shlwapi_symbol` agar mendukung `SymbolLookup::Ordinal` + fallback `cef_os_wave5b`; rutekan fallback `dbghelp` & `iphlpapi`)
- Modify: `crates/linux-host/src/media_stubs_wave3b.rs` (rutekan fallback `winmm`, `hid`, `imm32` ke `cef_os_wave5b`)
- Modify: `crates/linux-host/src/ws2_32_api.rs` (rutekan fallback `ws2_32` ke `cef_os_wave5b`)
- Modify: `crates/linux-host/src/crypto_wintrust_api.rs` (rutekan fallback `crypt32` ke `cef_os_wave5b`)
- Modify: `crates/linux-host/src/thin_modules_wave4c.rs` (rutekan fallback `propsys` ke `cef_os_wave5b`)
- Modify: `crates/linux-host/src/os_wave5a.rs` (rutekan fallback `secur32`, `userenv`, `wininet` ke `cef_os_wave5b`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_five_b()`), `msvcrt_abort`, `set_last_error_code`, `win64_set_event` (atau NTSync `set_event` untuk `WSASetEvent`), `win64_virtual_alloc`/`win64_virtual_free` (untuk `VirtualAllocEx`/`VirtualFreeEx` proses aktif)
- Produces:
  - 14 fungsi `resolve_*_wave5b_symbol` pada `cef_os_wave5b.rs` yang bersama resolver eksisting menutup **100% dari 170 simbol bernama + 5 ordinal** (`shell32!#2/#4/#680`, `shlwapi!#12/#437`).
  - Kontrak nyata: `lstrcmpW`, `CheckRemoteDebuggerPresent` (menulis `0`, return `1`), `IsProcessInJob` (menulis `0`, return `1`), `GlobalSize`, `HeapLock`/`HeapUnlock` (`1`), `GetSystemDefaultLCID` (`0x0409`), `GetUserDefaultLangID` (`0x0409`), `GetUserDefaultUILanguage` (`0x0409`), `LCIDToLocaleName` (`"en-US"`), `LocaleNameToLCID` (`0x0409`), `ResolveLocaleName` (`"en-US"`), `QueryUnbiasedInterruptTime`, `LocalFileTimeToFileTime`, `GetPriorityClass` (`0x20`), `SetPriorityClass` (`1`), `GetProcessHandleCount`, `GetProcessHeaps`, `GetThreadPriorityBoost`/`SetThreadPriorityBoost`, `GetThreadGroupAffinity`, `FreeConsole` (`1`), `GetComputerNameExA`, `RemoveDirectoryA`, `VirtualAllocEx`/`VirtualFreeEx`/`WriteProcessMemory` (hanya pseudo-handle proses aktif `u64::MAX`, tolak handle asing dengan `ERROR_ACCESS_DENIED = 5`), `RaiseFailFastException` (`-> !`), `PathFindExtensionW`, `PathRemoveExtensionW`, `SHGetSpecialFolderPathW`, `shell32!#680` (`IsUserAnAdmin` → `0`), dan `WSASetEvent`.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

Tambahkan pada `crates/linux-host/src/cef_os_wave5b.rs`:
- `cef_os_wave5b_resolves_all_170_named_and_5_ordinals_and_enforces_hot_contracts`:
  - Iterasi `SymbolRegistry::wave_five_b()` dan pastikan seluruh 170 simbol bernama + 5 ordinal milik ke-14 modul meresolusi non-nol lewat resolver publik masing-masing modul (`resolve_kernel32_symbol`, `resolve_shell32_symbol`, `resolve_shlwapi_symbol`, `resolve_winmm_symbol`, `resolve_ws2_32_symbol`, `resolve_secur32_symbol`, `resolve_crypt32_symbol`, `resolve_iphlpapi_symbol`, `resolve_userenv_symbol`, `resolve_imm32_symbol`, `resolve_propsys_symbol`, `resolve_dbghelp_symbol`, `resolve_hid_symbol`, `resolve_wininet_symbol`) (Review Focus #2).
  - Verifikasi `k32_lstrcmp_w`, `k32_check_remote_debugger_present` (menulis `0`, return `1`), `k32_is_process_in_job` (menulis `0`, return `1`), `k32_lcid_to_locale_name(0x0409, ...)` menulis `"en-US"`, `k32_query_unbiased_interrupt_time` menulis nilai `> 0`, `k32_write_process_memory` menolak handle proses asing (`0x1234`) dengan `0` dan menyalin memori pada pseudo-handle `u64::MAX` (Review Focus #3).
  - Verifikasi `shlwapi_path_find_extension_w(L"foo.dll")` menunjuk `".dll"` dan `shlwapi_path_remove_extension_w` memotong ke `"foo"`; `shell32!#680` mengembalikan `0`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- cef_os_wave5b_resolves`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `cef_os_wave5b.rs` dan hubungkan ke 7 berkas resolver eksisting**

- Pastikan `k32_raise_fail_fast_exception` bertipe `extern "win64" fn(*const u8, *const u8, u32) -> !` (memanggil `log_traced_stub_once` lalu `msvcrt_abort()`, Review Focus #3).
- Pastikan `VirtualAllocEx`/`VirtualFreeEx`/`WriteProcessMemory` menolak `hProcess != u64::MAX` dengan `set_last_error_code(5)` (`ERROR_ACCESS_DENIED`) dan return `0`/null.
- Pastikan semua simbol dingin memakai `define_traced_stub!` dengan kode error aman (`Zero`, `One`, `Win32Error(120)`, `Hresult(0x8000_4001)`, `Hresult(0x8009_0302)`, `NtStatus(0xC011_0001)`).

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add Wave 5B CEF extensions across 14 OS modules (170 named + 5 ordinals)"
```

---

### Task 4: `wayland-runner` & `executable-runner` — `user32_wave5b.rs` (+118), `gdi32_wave5b.rs` (+94), `oleaut32` (+13 Ordinal), & `inspect` → `wave_five_b`

**Files:**
- Create: `crates/wayland-runner/src/user32_wave5b.rs` (118 simbol tambahan `user32.dll` Wave 5B: implementasi nyata untuk geometri `Rect`, string `Char*`, properti jendela `SetPropW`/`GetPropW`/`RemovePropW`, `RegisterWindowMessageW`/`RegisterClipboardFormatW`, query jendela/keyboard/warna `GetWindowTextW`/`IsWindowEnabled`/`EnableWindow`/`IsZoomed`/`IsChild`/`GetAncestor`/`GetSysColor`/`GetKeyboardState`/`SetKeyboardState`/`MapVirtualKeyW`/`MapVirtualKeyExW`/`EnumDisplaySettingsExW`/`PostThreadMessageW`/`GetWindowDC`, plus traced stubs untuk DDE/menu/caret/desktop/winstation/touch/dialog)
- Create: `crates/wayland-runner/src/gdi32_wave5b.rs` (94 simbol tambahan `gdi32.dll` Wave 5B: pembuat/penghapus handle objek sintetis aman untuk brush/pen/font/bitmap/region/palette/DC + traced stubs untuk metafile/print/path/clip/text)
- Modify: `crates/wayland-runner/src/user32_api.rs` (rutekan fallback `resolve_user32_symbol` ke `user32_wave5b::resolve_user32_wave5b_symbol`, ekspor `pub(crate)` helper `state_lock`/`user32_enum_display_settings_w`/`user32_post_message_w` yang dipakai ulang)
- Modify: `crates/wayland-runner/src/gdi32_api.rs` (rutekan fallback `resolve_gdi32_symbol` ke `gdi32_wave5b::resolve_gdi32_wave5b_symbol`)
- Modify: `crates/wayland-runner/src/ole_com_api.rs` (tambah 13 ordinal `oleaut32.dll`: `#10, #16, #17, #19, #20, #26, #77, #161, #162, #185, #277, #314, #411` sebagai traced stubs aman sesuai ketetapan Builder Check M5)
- Modify: `crates/wayland-runner/src/main.rs` (deklarasi `mod gdi32_wave5b; mod user32_wave5b;` dan ganti `inspect` ke `SymbolRegistry::wave_five_b()`)
- Modify: `crates/executable-runner/src/main.rs` (ganti `inspect` ke `SymbolRegistry::wave_five_b()`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_five_b()`), `RectLayout`, `WindowHandle`, `WindowRegistry`, `MessageQueue`
- Produces:
  - `user32_wave5b::resolve_user32_wave5b_symbol(&str) -> Option<usize>` (118 simbol)
  - `gdi32_wave5b::resolve_gdi32_wave5b_symbol(&str) -> Option<usize>` (94 simbol)
  - `ole_com_api::resolve_oleaut32_symbol` (22 ordinal: 9 lama + 13 baru)
  - `win64-runner inspect` & `win64-wayland-runner inspect` memakai `SymbolRegistry::wave_five_b()` (**1.713 nama + 110 ordinal**).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/wayland-runner/src/user32_wave5b.rs`:
  - `user32_wave5b_resolves_all_118_symbols_and_handles_rects_props_messages_and_display_ex`:
    - Verifikasi seluruh 118 simbol baru `user32.dll` pada `SymbolRegistry::wave_five_b()` meresolusi non-nol lewat `user32_api::resolve_user32_symbol`.
    - Verifikasi `EqualRect`, `InflateRect`, `IntersectRect` (overlap dan disjoint), `IsRectEmpty`, `SetRectEmpty` (termasuk pointer null aman).
    - Verifikasi `SetPropW`/`GetPropW`/`RemovePropW` untuk kunci string UTF-16LE maupun atom (`0x1234`), serta `RegisterWindowMessageW` deterministik di `0xC000..=0xFFFF`.
    - Verifikasi `EnumDisplaySettingsExW` mengembalikan `1` untuk `mode_num == 0` / `u32::MAX` dan `0` untuk `mode_num == 1` (Review Focus #4).
- `crates/wayland-runner/src/gdi32_wave5b.rs`:
  - `gdi32_wave5b_resolves_all_94_symbols_and_allocates_safe_object_handles`:
    - Verifikasi seluruh 94 simbol baru `gdi32.dll` pada `SymbolRegistry::wave_five_b()` meresolusi non-nol lewat `gdi32_api::resolve_gdi32_symbol`.
    - Verifikasi `CreateSolidBrush`, `CreatePen`, `CreateRectRgn`, `CreateFontIndirectW` mengembalikan handle non-nol dan aman saat argumen null.
- `crates/wayland-runner/src/ole_com_api.rs`:
  - `oleaut32_wave5b_resolves_all_22_ordinals_without_collision`:
    - Verifikasi seluruh 22 entri `oleaut32.dll` pada `SymbolRegistry::wave_five_b().ordinal_entries()` meresolusi non-nol lewat `resolve_oleaut32_symbol` (Review Focus #2).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner -- user32_wave5b_resolves gdi32_wave5b_resolves oleaut32_wave5b_resolves`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `user32_wave5b.rs`, `gdi32_wave5b.rs`, 13 ordinal `oleaut32.dll`, dan perbarui `inspect` di kedua runner**

- Pastikan `EnumDisplaySettingsExW` mengecek `mode_num == 0 || mode_num == u32::MAX || mode_num == u32::MAX - 1` sebelum mengisi `DEVMODEW`, dan mengembalikan `0` untuk `mode_num >= 1` lainnya (Review Focus #4).
- Pastikan seluruh fungsi `extern "win64"` memiliki `<= 12` parameter (atau memakai `define_traced_stub!` untuk fungsi dingin berparameter > 12 seperti `CreateFontW` 14 argumen agar tidak melanggar `too-many-arguments-threshold = 12` tanpa `#[allow]`).

- [ ] **Step 4: Verifikasi seluruh test `wayland-runner` & Clippy workspace**

Run:
```bash
cargo test -p wayland-runner && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/wayland-runner/ crates/executable-runner/
git commit -m "feat(m5-wave5b): add Wave 5B user32/gdi32/oleaut32 symbols and switch inspect to wave_five_b"
```

---

### Task 5: Fixture PE64 Wave 5B (Modul CEF + `.drv` + 5 Modul Ordinal) & Gerbang E2E `0 Missing` OS pada Seluruh 39 Plugin HSR + `StarRail.exe` + `ZFGameBrowser.exe`

**Files:**
- Create: `fixtures/windows-m5/dwmapi_m5b.def`, `fixtures/windows-m5/winspool_m5b.def`, `fixtures/windows-m5/uxtheme_m5b.def`, `fixtures/windows-m5/shell32_m5b.def`, `fixtures/windows-m5/shlwapi_m5b.def`, `fixtures/windows-m5/oleaut32_m5b.def`, `fixtures/windows-m5/kernel32_m5b.def`, `fixtures/windows-m5/user32_m5b.def`, `fixtures/windows-m5/gdi32_m5b.def`, `fixtures/windows-m5/wave5b_cef_ordinals_test.c`
- Modify: `fixtures/windows-m5/build_m5_fixtures.sh` (tambahkan langkah kompilasi & link `wave5b_cef_ordinals_test.exe` termasuk impor ordinal `#203`, `#47`, `#680`, `#12`, `#10`)
- Modify: `crates/executable-runner/tests/end_to_end.rs` (tambah `wave_five_b_cef_modules_and_ordinals_pass_e2e` dan `wave_five_b_inspect_all_39_plugins_starrail_and_zfgamebrowser_has_zero_os_missing`)

**Interfaces:**
- Consumes: Task 1–4 (`SymbolRegistry::wave_five_b()`, `.drv` loader, 20 thin modules, 14 OS extensions, `user32_wave5b`, `gdi32_wave5b`, 20 ordinals)
- Produces:
  - `fixtures/windows-m5/build/wave5b_cef_ordinals_test.exe` memverifikasi eksekusi nyata lintas `winspool.drv` (nama + `#203`), `uxtheme.dll` (nama + `#47`), `shell32.dll` (`#680`), `shlwapi.dll` (`PathFindExtensionW` + `#12`), `oleaut32.dll` (`#10`), `dwmapi.dll!DwmIsCompositionEnabled`, `kernel32.dll!lstrcmpW`/`CheckRemoteDebuggerPresent`/`LCIDToLocaleName`, `user32.dll!EqualRect`/`SetPropW`/`GetPropW`/`RegisterWindowMessageW`/`EnumDisplaySettingsExW`, dan `gdi32.dll!CreateSolidBrush`.
  - Gerbang E2E **`0 missing` OS pada seluruh 41 biner HSR** (39 plugin DLL + `StarRail.exe` + `ZFGameBrowser.exe`, hanya menyisakan simbol eksternal disk dari `zf_cef.dll`, `chrome_elf.dll`, `dxgi.dll`, `d3d11.dll`, `unityplayer.dll`) (Review Focus #1, #2, #4, #5).

- [ ] **Step 1: Buat seluruh `.def`, `wave5b_cef_ordinals_test.c`, perbarui `build_m5_fixtures.sh`, lalu bangun fixture**

Run: `bash fixtures/windows-m5/build_m5_fixtures.sh`
Expected: `wave5b_cef_ordinals_test.exe` terbangun bersih tanpa warning.

- [ ] **Step 2: Tambahkan 2 E2E test di `crates/executable-runner/tests/end_to_end.rs`**

- `wave_five_b_cef_modules_and_ordinals_pass_e2e`:
  - Jalankan `target/release/win64-wayland-runner run fixtures/windows-m5/build/wave5b_cef_ordinals_test.exe` → verifikasi exit `0` dan stdout memuat `WINSPOOL_OK=1`, `UXTHEME_OK=1`, `DWM_OK=1`, `ORDINALS_OK=1`, `K32_CEF_OK=1`, `USER32_CEF_OK=1`, `GDI32_CEF_OK=1`, `PASS: wave5b-complete`.
- `wave_five_b_inspect_all_39_plugins_starrail_and_zfgamebrowser_has_zero_os_missing`:
  - Jika `/mnt/SSD_Data/GAME/HSR/StarRail_Data/Plugins/x86_64` ada, pindai **SELURUH 39 `.dll`** di folder tersebut plus `ZFGameBrowser.exe` dan `/mnt/SSD_Data/GAME/HSR/StarRail.exe` (`41` biner total).
  - Pastikan setiap baris `[MISSING] ` hanya berasal dari 5 DLL eksternal disk (`zf_cef.dll!`, `chrome_elf.dll!`, `dxgi.dll!createdxgifactory`, `dxgi.dll!createdxgifactory1`, `d3d11.dll!d3d11createdevice`, `unityplayer.dll!unitymain`) — **0 simbol OS hilang** di seluruh 41 biner (Review Focus #5).

- [ ] **Step 3: Build release workspace, jalankan seluruh test workspace & Clippy**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: 100% PASS, 0 warning.

- [ ] **Step 4: Commit Task 5**

```bash
git add fixtures/windows-m5/ crates/executable-runner/tests/end_to_end.rs
git commit -m "test(m5-wave5b): add CEF/ordinal/.drv E2E fixture and 0-OS-missing gate across all 39 HSR plugins + ZFGameBrowser"
```

---

### Task 6: Gerbang Kualitas Penuh, Miri Penuh, Audit `AGENTS.md`, Laporan Wave 5B, & Final Review `pro`

**Files:**
- Create: `docs/superpowers/reports/2026-12-29-milestone5-wave5b-report.md`

**Interfaces:**
- Consumes: Task 1–5 (`309a524..HEAD`)
- Produces:
  - Bukti verifikasi penuh Wave 5B (`cargo build --release --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +nightly miri test -p portable-executable -p windows-runtime`, `readelf -d target/release/win64-runner`, audit statis `AGENTS.md`).
  - Laporan Wave 5B + final whole-branch review `pro` atas `309a524..HEAD` + 1 fix pass TDD bila ada temuan Critical/Important.

- [ ] **Step 1: Jalankan gerbang penuh & audit statis `AGENTS.md`**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
readelf -d target/release/win64-runner | head -n 10
```
Verifikasi juga: `0` `#[allow]`, `0` `.unwrap()`/`.expect()` di 4 crate inti, `0` kode OpenSSL/grafis/`libc` di 4 crate inti, `0` kebocoran `dolphin`/`shadow`, dan baris 1 copyright pada seluruh `.rs` baru/diubah.

- [ ] **Step 2: Tulis laporan Wave 5B & commit rencana + laporan**

```bash
git add docs/superpowers/plans/2026-12-29-milestone5-wave5b-cef-plugins-ordinals.md docs/superpowers/reports/2026-12-29-milestone5-wave5b-report.md
git commit -m "docs(m5-wave5b): record Wave 5B verification report and 0-OS-missing gate on all 39 HSR plugins"
```

- [ ] **Step 3: Bangun review package `309a524..HEAD`, kirim ke reviewer independen `pro`, dan eksekusi 1 fix pass TDD untuk seluruh Critical/Important**
