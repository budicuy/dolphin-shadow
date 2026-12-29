<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Milestone 5 Wave 5A — Penuntasan 35 Plugin Non-CEF HSR (`0 Missing` OS), Forwarding `api-ms-win-crt-*`, & `BuiltinPriority::FallbackAfterDisk` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup seluruh **272 simbol unik baru** (96 simbol Win32 OS non-CEF + `advapi32!EventSetInformation` + 36 simbol UCRT baru di `msvcrt.dll` + 15 `vcruntime140.dll` + 118 `msvcp140.dll` + 6 `concrt140.dll`), menambahkan `BuiltinPriority::FallbackAfterDisk` pada `ModuleLoader`, serta meluluskan gerbang E2E **`0 missing` OS pada seluruh 35 plugin non-CEF HSR + `StarRail.exe`** (dan memverifikasi `FallbackAfterDisk` dengan fixture PE64 sintetis).

**Architecture:** `BuiltinPriority::FallbackAfterDisk`, forwarding `api-ms-win-crt-*` → `msvcrt.dll`, dan `SymbolRegistry::wave_five_a()` (**1.249 simbol bernama + 90 ordinal**) ditempatkan murni `#![no_std]` dan Miri-verified di `windows-runtime`. Pembaruan pencarian disk-sebelum-builtin di `ModuleLoader`, 36 simbol UCRT + `vcruntime140`/`msvcp140`/`concrt140` (`crt_wave5a.rs`), dan 8 modul/perluasan OS non-grafis (`dinput8`, `secur32`, `userenv`, `wininet`, `cfgmgr32`, `kernel32`, `advapi32`, `bcrypt`, `crypt32`, `dbghelp`, `shlwapi`, `ws2_32` pada `os_wave5a.rs`) ditempatkan di `linux-host` (`#![no_std]`, nol `libc`/OpenSSL). Perluasan `user32` (11), `gdi32` (3), dan `ole32` (2) ditempatkan di `wayland-runner`, dan perintah `inspect` pada kedua runner beralih ke `SymbolRegistry::wave_five_a()`.

**Tech Stack:** Rust 2024 (`#![no_std]` 4 crate inti + `std`/`dlopen` khusus `wayland-runner`), clang/lld-link freestanding PE64 fixtures, Miri nightly, Clippy `-D warnings`.

**Spec:** [2026-12-29-milestone5-full-plugins-visual-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone5-full-plugins-visual-playable-design.md)

## Global Constraints

- **Isolasi repo:** Dilarang memodifikasi atau menyalin kode dari `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`. Jangan pernah meng-commit biner berhak cipta (`StarRail.exe`, DLL game, DXVK, atau VC++ Redist Microsoft).
- **Penamaan & copyright:** Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, biner, `Cargo.toml`, komentar, atau output CLI (kecuali nama folder root dan baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` pada setiap berkas `.rs`).
- **Kualitas & keamanan Rust:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`/`.expect()` di 4 crate inti, `dead_code = "deny"`, komentar bergaya Linux kernel-doc pada API publik dan `// SAFETY:` di atas setiap blok `unsafe`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]`, struct ABI `#[repr(C)]` fixed-width + compile-time `size_of`/`offset_of!` asserts, seluruh `extern "win64"` hanya memakai tipe fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, tanpa `usize`/`isize`), enum pengganti multi-`bool` (`BuiltinPriority`), `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance, inline-first `[T; N]` / `SmallVec`.
- **Kemurnian 4 crate inti:** `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner` wajib tetap `#![no_std]`, bebas `std`/`libc`/OpenSSL/grafis, Miri-verified (`portable-executable` + `windows-runtime`), **NTSync-only**, dan **Wayland-only**.
- **Keputusan Opsi 1A & ketetapan Builder Check:** `vcruntime140.dll`, `msvcp140.dll`, dan `concrt140.dll` seluruhnya memakai `BuiltinPriority::FallbackAfterDisk` (diverifikasi dengan DLL PE64 sintetis, bukan biner Microsoft). `wininet.dll` (11 simbol Wave 5A) dan `secur32.dll` (7 simbol Wave 5A) dimulai sebagai *traced stub* aman di `linux-host` (belum merombak `winhttp_api.rs`). `dinput8.dll!DirectInput8Create` mengembalikan `E_NOINTERFACE` (`0x8000_4002`) dan menolkan `*ppvOut`.

## Review Focus

1. **Semantik `BuiltinPriority::FallbackAfterDisk` vs `OverrideDisk` di ketiga jalur `ModuleLoader`:** Saat file PE64 sintetis dengan nama modul `FallbackAfterDisk` (mis. `vcruntime140.dll`) hadir di direktori exe atau `system32`, `ModuleLoader` wajib memuat PE dari disk (bukan builtin); saat file tidak ada di disk, `ModuleLoader` wajib fallback ke builtin host — sementara modul `OverrideDisk` (mis. `vulkan-1.dll`, `dinput8.dll`) wajib tetap memprioritaskan builtin meski file decoy ada di disk (diuji di Task 1, Task 2, Task 5).
2. **Keunikan & kelengkapan `SymbolRegistry::wave_five_a()` (1.249 bernama + 90 ordinal) + forwarding `api-ms-win-crt-*`:** Forwarding `api-ms-win-crt-*` → `msvcrt.dll` wajib mencakup 21 simbol yang sudah ada + 36 simbol baru tanpa duplikat `(library, name)`, dan setiap dari 272 simbol baru wajib meresolusi ke alamat handler non-nol di resolver modulnya (diuji di Task 1, Task 2, Task 3, Task 4).
3. **Kontrak `InControlNative` & `dinput8.dll` (`DirectInput8Create`, `SetThreadExecutionState`, `StrCmpW`, `LoadCursorW`, `SendInput`):** `DirectInput8Create` wajib menolkan `*ppvOut` (bila non-null) dan mengembalikan `0x8000_4002` (`E_NOINTERFACE`); `SetThreadExecutionState` wajib menyimpan dan mengembalikan state sebelumnya (default `0x8000_0000`) serta menolak `0` sebagai query-only tanpa mengubah state; `StrCmpW` wajib membandingkan UTF-16LE case-sensitive secara akurat (diuji di Task 3, Task 4, Task 5).
4. **Keamanan UCRT/CRT baru (`msvcrt.dll` +36 & `vcruntime140.dll` 15):** `_initialize_onexit_table`/`_register_onexit_function`/`_execute_onexit_table` wajib menangani pointer null dengan aman tanpa crash, `atoi`/`atof`/`sqrt`/`sqrtf`/`sin`/`cos`/`atan2`/`modf` wajib akurat dan bebas UB tanpa `std`, serta `memcpy`/`memmove`/`memset`/`memcmp`/`memchr` pada `vcruntime140.dll` wajib mendelegasikan ke implementasi `msvcrt_api.rs` yang sudah teruji (diuji di Task 2, Task 5).
5. **Gerbang `0 missing` OS pada seluruh 35 plugin non-CEF HSR + `StarRail.exe` & kemurnian statis `win64-runner`:** Output `win64-runner inspect` pada seluruh 35 DLL non-CEF di `/mnt/SSD_Data/GAME/HSR/StarRail_Data/Plugins/x86_64/` + `StarRail.exe` wajib memiliki **0** simbol OS hilang (hanya `dxgi.dll!CreateDXGIFactory`, `d3d11.dll!D3D11CreateDevice`, dan `UnityPlayer.dll!UnityMain` sebagai eksternal disk), `win64-runner` tetap 100% statis, dan Miri `portable-executable` + `windows-runtime` 100% PASS (diuji di Task 5 & Task 6).

---

### Task 1: `windows-runtime` — `BuiltinPriority::FallbackAfterDisk`, Forwarding `api-ms-win-crt-*`, & `SymbolRegistry::wave_five_a()` (`#![no_std]`, Miri-Verified)

**Files:**
- Create: `crates/windows-runtime/src/wave5a_symbols.rs` (272 simbol bernama Wave 5A dalam `pub static WAVE_FIVE_A_EXTRA_SYMBOLS`)
- Modify: `crates/windows-runtime/src/module_table.rs` (tambah varian `BuiltinPriority::FallbackAfterDisk` + metode `BuiltinModuleRegistry::register_with_priority`)
- Modify: `crates/windows-runtime/src/symbol_registry.rs` (tambah `SymbolId::WaveFiveA(u16)`, forwarding `api-ms-win-crt-*` → `"msvcrt.dll"` di `canonicalize_library_name`, `WAVE_FIVE_A_SYMBOLS`, dan `SymbolRegistry::wave_five_a()`)
- Modify: `crates/windows-runtime/src/lib.rs` (deklarasi `pub mod wave5a_symbols;` & re-export `WAVE_FIVE_A_SYMBOLS`)

**Interfaces:**
- Consumes: `SymbolEntry`, `SymbolRegistry::wave_four_c()`, `BuiltinModuleRegistry`
- Produces:
  - `windows_runtime::module_table::BuiltinPriority::{OverrideDisk, FallbackAfterDisk}`
  - `BuiltinModuleRegistry::register_with_priority(&mut self, name: &str, handle: ModuleHandle, resolver: BuiltinSymbolResolver, priority: BuiltinPriority)`
  - `SymbolRegistry::canonicalize_library_name("api-ms-win-crt-*") -> "msvcrt.dll"`
  - `SymbolRegistry::wave_five_a()` (**1.249 nama + 90 ordinal**: seluruh Wave 4C 977 + 272 simbol Wave 5A: `advapi32` +3, `bcrypt` +3, `cfgmgr32` +9, `concrt140` +6, `crypt32` +13, `dbghelp` +7, `dinput8` +1, `gdi32` +3, `kernel32` +21, `msvcp140` +118, `msvcrt` +36, `ole32` +2, `secur32` +7, `shlwapi` +2, `user32` +11, `userenv` +1, `vcruntime140` +15, `wininet` +11, `ws2_32` +3).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/windows-runtime/src/module_table.rs`:
  - `builtin_module_registry_preserves_override_and_fallback_after_disk_priorities`: daftarkan modul `OverrideDisk` dan modul `FallbackAfterDisk` lewat `register_with_priority`, verifikasi `find()` mengembalikan `priority` yang tepat (Review Focus #1).
- `crates/windows-runtime/src/symbol_registry.rs`:
  - `symbol_registry_wave_five_a_forwards_ucrt_and_resolves_all_1249_named_without_duplicates`: verifikasi `canonicalize_library_name("api-ms-win-crt-runtime-l1-1-0.dll") == "msvcrt.dll"`, `canonicalize_library_name("api-ms-win-crt-stdio-l1-1-0.dll") == "msvcrt.dll"`, `wave_five_a().entries().len() == 1249`, `ordinal_entries().len() == 90`, nol duplikat `(library, name)` / `(library, ordinal)`, dan sampel resolusi tiap DLL baru (`dinput8.dll!DirectInput8Create`, `cfgmgr32.dll!CM_Locate_DevNodeW`, `secur32.dll!AcquireCredentialsHandleW`, `userenv.dll!GetUserProfileDirectoryW`, `wininet.dll!InternetOpenA`, `vcruntime140.dll!__C_specific_handler`, `msvcp140.dll` sampel, `concrt140.dll` sampel, `advapi32.dll!EventSetInformation`, `api-ms-win-crt-stdio-l1-1-0.dll!__acrt_iob_func`) (Review Focus #2).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p windows-runtime -- builtin_module_registry_preserves symbol_registry_wave_five_a`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `BuiltinPriority::FallbackAfterDisk`, `wave5a_symbols.rs` (272 simbol dari manifes otoritatif), forwarding `api-ms-win-crt-*`, dan `SymbolRegistry::wave_five_a()`**

- Pastikan tabel `WAVE_FIVE_A_EXTRA_SYMBOLS` dan `WAVE_FIVE_A_SYMBOLS` bertipe `pub static` (hindari copy besar di stack).

- [ ] **Step 4: Verifikasi test, Miri tertarget, dan Clippy `windows-runtime`**

Run:
```bash
cargo test -p windows-runtime && \
cargo +nightly miri test -p windows-runtime -- module_table symbol_registry_wave_five_a && \
cargo clippy -p windows-runtime --all-targets -- -D warnings
```
Expected: PASS penuh, 0 UB, 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/
git commit -m "feat(windows-runtime): add FallbackAfterDisk priority, api-ms-win-crt forwarding, and Wave 5A symbol registry (1249 named)"
```

---

### Task 2: `linux-host` — `ModuleLoader` `FallbackAfterDisk`, 36 Simbol UCRT di `msvcrt.dll`, `vcruntime140.dll` (15), & Fallback `msvcp140`/`concrt140` (124)

**Files:**
- Create: `crates/linux-host/src/crt_wave5a.rs` (36 simbol UCRT untuk `msvcrt.dll`, 15 simbol `vcruntime140.dll`, 118 traced stubs `msvcp140.dll`, 6 traced stubs `concrt140.dll`, plus konstanta `BUILTIN_VCRUNTIME140_HANDLE = 0x27`, `BUILTIN_MSVCP140_HANDLE = 0x28`, `BUILTIN_CONCRT140_HANDLE = 0x29`)
- Modify: `crates/linux-host/src/module_loader.rs` (tangani `BuiltinPriority::FallbackAfterDisk` di ketiga titik lookup builtin: muat dari disk lebih dulu sebelum fallback ke builtin; tambah forwarding `api-ms-win-crt-*` → `"msvcrt.dll"`)
- Modify: `crates/linux-host/src/msvcrt_api.rs` (rutekan fallback nama baru `msvcrt.dll` ke `crt_wave5a::resolve_ucrt_wave5a_symbol`, dan ekspor `pub(crate)` untuk helper memori/IO/math yang dipakai ulang `vcruntime140.dll`)
- Modify: `crates/linux-host/src/image_loader.rs` (tambah `pub priority: BuiltinPriority` dengan default helper atau registrasi `FallbackAfterDisk` untuk `vcruntime140.dll`, `msvcp140.dll`, `concrt140.dll`)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi `pub mod crt_wave5a;`)

**Interfaces:**
- Consumes: Task 1 (`BuiltinPriority::{OverrideDisk, FallbackAfterDisk}`, `register_with_priority`, `SymbolRegistry::wave_five_a()`)
- Produces:
  - `ModuleLoader` menghormati `OverrideDisk` vs `FallbackAfterDisk` secara deterministik (bila file disk eksis untuk modul `FallbackAfterDisk`, PE disk dimuat; bila tidak ada di disk, builtin dipakai).
  - `crt_wave5a::{resolve_ucrt_wave5a_symbol, resolve_vcruntime140_symbol, resolve_msvcp140_symbol, resolve_concrt140_symbol}` + handles `0x27..0x29`.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/linux-host/src/module_loader.rs`:
  - `module_loader_fallback_after_disk_loads_disk_dll_when_present_and_builtin_when_absent`: uji dengan DLL PE64 valid di direktori temp (pakai builder PE minimal yang sudah ada di test `module_loader.rs`) bahwa modul `FallbackAfterDisk` memilih file disk ketika ada, memilih builtin ketika file tidak ada, dan `api-ms-win-crt-runtime-l1-1-0.dll` diteruskan ke `msvcrt.dll` (Review Focus #1).
- `crates/linux-host/src/crt_wave5a.rs`:
  - `crt_wave5a_resolves_all_ucrt_vcruntime_msvcp_concrt_and_executes_math_onexit`: verifikasi seluruh 36 nama UCRT (`msvcrt.dll`), 15 `vcruntime140.dll`, 118 `msvcp140.dll`, dan 6 `concrt140.dll` meresolusi non-nol; uji `atoi("-42") == -42`, `atof("3.5")`, `sqrt(9.0) == 3.0`, `sin(0.0) == 0.0`, `cos(0.0) == 1.0`, `_initialize_onexit_table` + `_register_onexit_function` + `_execute_onexit_table` (termasuk pointer null aman), serta `vcruntime140!memcpy`/`memset`/`memcmp` (Review Focus #2 & #4).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- module_loader_fallback_after_disk crt_wave5a_resolves`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `FallbackAfterDisk` di `module_loader.rs`, `crt_wave5a.rs`, dan registrasi di `image_loader.rs`**

- Untuk fungsi matematika `no_std` (`sin`, `cos`, `sinf`, `cosf`, `acosf`, `atan2`, `sqrt`, `sqrtf`, `modf`): gunakan `f64::sqrt` via intrinsik/instruksi `sqrtsd`/`sqrtss` (atau Newton-Raphson pure Rust tanpa `std`) serta deret Taylor/range-reduction deterministik yang bebas `libc`.
- Pastikan tidak ada 118 fungsi stub terpisah yang membengkakkan ukuran biner bila tidak perlu: boleh memakai `define_traced_stub!` atau macro generator bersih per simbol (semua tetap `extern "win64"` fixed-width, nol `#[allow]`).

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
git commit -m "feat(linux-host): add FallbackAfterDisk loader policy, 36 UCRT symbols, vcruntime140, and msvcp140/concrt140 fallbacks"
```

---

### Task 3: `linux-host` — 5 Modul Builtin Baru (`dinput8`, `secur32`, `userenv`, `wininet`, `cfgmgr32`) & Perluasan OS Wave 5A (`kernel32` +21, `crypt32` +13, `dbghelp` +7, `advapi32` +2, `bcrypt` +3, `shlwapi` +2, `ws2_32` +3)

**Files:**
- Create: `crates/linux-host/src/os_wave5a.rs` (`dinput8.dll` `0x23`, `secur32.dll` `0x24`, `userenv.dll` `0x25`, `wininet.dll` `0x26`, `cfgmgr32.dll` `0x2A`, plus resolver tambahan `kernel32` +21, `shlwapi` +2, `dbghelp` +7, `advapi32` +2, `bcrypt` +3)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi `pub mod os_wave5a;`)
- Modify: `crates/linux-host/src/iocp_threadpool_api.rs` atau `crates/linux-host/src/kernel32_wave3a.rs` (rutekan 21 simbol baru `kernel32.dll` Wave 5A ke `os_wave5a::resolve_kernel32_wave5a_symbol`)
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (rutekan `advapi32` +2: `GetSidSubAuthorityCount`/`RegEnumValueA`, `shlwapi` +2: `PathMatchSpecW`/`StrCmpW`, `dbghelp` +7: `Sym*`, `bcrypt` +3: `BCryptDecrypt`/`BCryptExportKey`/`BCryptImportKey`)
- Modify: `crates/linux-host/src/crypto_wintrust_api.rs` (tambah 13 simbol `crypt32.dll` Wave 5A)
- Modify: `crates/linux-host/src/ws2_32_api.rs` (tambah 3 simbol `ws2_32.dll` Wave 5A: `WSAGetOverlappedResult`, `WSARecvFrom`, `WSASendTo`)
- Modify: `crates/linux-host/src/image_loader.rs` (daftarkan 5 modul baru `dinput8`, `secur32`, `userenv`, `wininet`, `cfgmgr32`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_five_a()`), `psapi_get_process_memory_info` (untuk `K32GetProcessMemoryInfo`), `SrwLockLayout` (untuk `TryAcquireSRWLockShared`), `CryptoProvider` (untuk `BCryptDecrypt`)
- Produces:
  - `os_wave5a::{BUILTIN_DINPUT8_HANDLE, BUILTIN_SECUR32_HANDLE, BUILTIN_USERENV_HANDLE, BUILTIN_WININET_HANDLE, BUILTIN_CFGMGR32_HANDLE}` dan seluruh resolvernya.
  - Seluruh 79 simbol OS non-grafis Wave 5A meresolusi ke handler non-nol.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/linux-host/src/os_wave5a.rs`:
  - `os_wave5a_dinput8_execution_state_strcmp_w_and_all_79_os_symbols_resolve`:
    - Verifikasi `DirectInput8Create` menolkan `*ppvOut` dan mengembalikan `0x8000_4002` (`E_NOINTERFACE`).
    - Verifikasi `SetThreadExecutionState(0x8000_0003)` mengembalikan `0x8000_0000` (default sebelumnya), panggilan berikutnya dengan `0` (query) mengembalikan `0x8000_0003` tanpa mengubah state, dan `0x8000_0000` memulihkan state.
    - Verifikasi `StrCmpW("Abc", "Abc") == 0`, `StrCmpW("Abc", "abc") < 0`, `PathMatchSpecW("foo.dll", "*.dll") == 1`, `lstrlenA("hello") == 5`, `GetProductInfo` menulis `0x30` (`PRODUCT_PROFESSIONAL`), `TryAcquireSRWLockShared` berhasil saat bebas dan gagal saat terkunci eksklusif, `GetUserProfileDirectoryW` menulis `C:\users\player`, dan seluruh 79 simbol OS non-grafis Wave 5A pada `SymbolRegistry::wave_five_a()` meresolusi non-nol (Review Focus #2 & #3).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- os_wave5a_dinput8`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `os_wave5a.rs` dan hubungkan ke `kernel32_wave3a.rs`, `os_builtins_wave3a.rs`, `crypto_wintrust_api.rs`, `ws2_32_api.rs`, dan `image_loader.rs`**

- Pastikan `K32GetProcessMemoryInfo` langsung mendelegasikan ke implementasi nyata `psapi.dll!GetProcessMemoryInfo` (`/proc/self/statm`).
- Pastikan `wininet.dll` (11), `secur32.dll` (7), `cfgmgr32.dll` (9), `dbghelp.dll` `Sym*` (7), dan 13 `crypt32.dll` tambahan memakai `define_traced_stub!` dengan return value aman sesuai kontrak Win32 (`0` / `0x8009_0302` `SEC_E_UNSUPPORTED_FUNCTION` / `CR_NO_SUCH_DEVNODE = 13`).
- Pastikan semua fungsi `extern "win64"` 100% fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, nol `usize`/`isize`).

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
git commit -m "feat(linux-host): add dinput8, secur32, userenv, wininet, cfgmgr32, and Wave 5A OS symbols"
```

---

### Task 4: `wayland-runner` & `executable-runner` — `USER32` (+11), `GDI32` (+3), `OLE32` (+2), & `SymbolRegistry::wave_five_a()`

**Files:**
- Modify: `crates/wayland-runner/src/user32_api.rs` (tambah 11 simbol Wave 5A: `CreateWindowExA`, `GetClassInfoW`, `GetQueueStatus`, `InvalidateRect`, `LoadCursorW`, `MsgWaitForMultipleObjectsEx`, `PostMessageW`, `SendInput`, `SetProcessDPIAware`, `UnregisterClassA`, `WindowFromDC`)
- Modify: `crates/wayland-runner/src/gdi32_api.rs` (tambah 3 simbol Wave 5A: `DescribePixelFormat`, `GetPixelFormat`, `StretchDIBits`)
- Modify: `crates/wayland-runner/src/ole_com_api.rs` (tambah 2 simbol Wave 5A: `CoRegisterInitializeSpy`, `CoRevokeInitializeSpy`)
- Modify: `crates/wayland-runner/src/main.rs` (ganti `inspect` ke `SymbolRegistry::wave_five_a()`)
- Modify: `crates/executable-runner/src/main.rs` (ganti `inspect` ke `SymbolRegistry::wave_five_a()`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_five_a()`), `MessageQueue`, `WindowRegistry`
- Produces:
  - 11 simbol `user32.dll`, 3 simbol `gdi32.dll`, 2 simbol `ole32.dll` meresolusi non-nol.
  - `win64-runner inspect` & `win64-wayland-runner inspect` mengaudit memakai `SymbolRegistry::wave_five_a()` (1.249 nama + 90 ordinal).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/wayland-runner/src/user32_api.rs`:
  - `user32_wave5a_post_message_queue_status_load_cursor_and_all_11_symbols_resolve`: verifikasi ke-11 simbol `user32.dll` Wave 5A meresolusi non-nol, `LoadCursorW` mengembalikan handle non-nol, `SetProcessDPIAware` mengembalikan `1`, `PostMessageW` mendorong pesan ke antrean dan membuat `GetQueueStatus(0xFFFF)` melaporkan bit `QS_POSTMESSAGE` (`0x0008`), lalu `PeekMessageW` mengambil pesan tersebut (Review Focus #2 & #3).
- `crates/wayland-runner/src/gdi32_api.rs`:
  - `gdi32_wave5a_pixel_format_and_stretch_dibits_resolve`: verifikasi `DescribePixelFormat`, `GetPixelFormat`, `StretchDIBits` meresolusi non-nol dan aman saat pointer null.
- `crates/wayland-runner/src/ole_com_api.rs`:
  - `ole32_wave5a_initialize_spy_symbols_resolve`: verifikasi `CoRegisterInitializeSpy` & `CoRevokeInitializeSpy` meresolusi non-nol dan mengembalikan `S_OK (0)`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner -- user32_wave5a_post_message gdi32_wave5a_pixel_format ole32_wave5a_initialize_spy`
Expected: FAIL.

- [ ] **Step 3: Implementasikan 11 simbol `user32.dll`, 3 simbol `gdi32.dll`, 2 simbol `ole32.dll`, dan perbarui `inspect` di kedua runner**

- Pastikan `PostMessageW` + `GetQueueStatus` terhubung langsung ke `state.msg_queue`.
- Pastikan `CreateWindowExA` mengonversi nama kelas & judul ANSI ke UTF-16LE lalu mendelegasikan ke `user32_create_window_ex_w`.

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
git commit -m "feat(m5-wave5a): add Wave 5A user32/gdi32/ole32 symbols and switch inspect to wave_five_a"
```

---

### Task 5: Fixture PE64 Wave 5A (`InControlNative` + UCRT + `FallbackAfterDisk`) & Gerbang E2E `0 Missing` OS pada 35 Plugin Non-CEF HSR + `StarRail.exe`

**Files:**
- Create: `fixtures/windows-m5/dinput8_m5.def`, `fixtures/windows-m5/kernel32_m5.def`, `fixtures/windows-m5/shlwapi_m5.def`, `fixtures/windows-m5/user32_m5.def`, `fixtures/windows-m5/ucrt_m5.def`, `fixtures/windows-m5/vcruntime140_m5.def`, `fixtures/windows-m5/vcruntime140_disk_override.c`, `fixtures/windows-m5/wave5a_plugins_ucrt_test.c`, `fixtures/windows-m5/build_m5_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs` (tambah `wave_five_a_dinput8_ucrt_and_fallback_after_disk_pass_e2e` dan `wave_five_a_inspect_all_35_non_cef_plugins_and_starrail_has_zero_os_missing`)

**Interfaces:**
- Consumes: Task 1–4 (`FallbackAfterDisk`, `api-ms-win-crt-*` forwarding, `dinput8`, `SetThreadExecutionState`, `StrCmpW`, `LoadCursorW`, `PostMessageW`, `SymbolRegistry::wave_five_a()`)
- Produces:
  - `fixtures/windows-m5/build/wave5a_plugins_ucrt_test.exe` + `fixtures/windows-m5/build/vcruntime140_override_probe.dll` (untuk menguji jalur disk-override vs builtin-fallback secara E2E).
  - Gerbang E2E **`0 missing` OS pada seluruh 35 DLL non-CEF HSR + `StarRail.exe`** (Review Focus #1 & #5).

- [ ] **Step 1: Buat seluruh `.def`, `wave5a_plugins_ucrt_test.c`, DLL override sintetis, dan `build_m5_fixtures.sh`, lalu bangun fixture**

Run: `bash fixtures/windows-m5/build_m5_fixtures.sh`
Expected: `wave5a_plugins_ucrt_test.exe` dan DLL sintetis terbangun bersih tanpa warning.

- [ ] **Step 2: Tambahkan 2 E2E test di `crates/executable-runner/tests/end_to_end.rs`**

- `wave_five_a_dinput8_ucrt_and_fallback_after_disk_pass_e2e`:
  1. Jalankan `win64-wayland-runner run fixtures/windows-m5/build/wave5a_plugins_ucrt_test.exe` tanpa `vcruntime140.dll` di direktori → verifikasi exit `0` dan stdout memuat `DINPUT8_OK=1`, `EXEC_STATE_OK=1`, `STRCMP_OK=1`, `UCRT_OK=1`, `USER32_OK=1`, `VCR_SOURCE=BUILTIN`, `PASS: wave5a-complete`.
  2. Salin `wave5a_plugins_ucrt_test.exe` + `vcruntime140_override_probe.dll` (di-rename menjadi `vcruntime140.dll`) ke direktori temp, jalankan ulang → verifikasi exit `0` dan stdout memuat `VCR_SOURCE=DISK` (membuktikan `FallbackAfterDisk` benar-benar memuat DLL disk saat ada!), lalu bersihkan direktori temp (Review Focus #1).
- `wave_five_a_inspect_all_35_non_cef_plugins_and_starrail_has_zero_os_missing`:
  - Jika `/mnt/SSD_Data/GAME/HSR/StarRail_Data/Plugins/x86_64` ada, pindai seluruh `.dll` di folder tersebut KECUALI 4 DLL kelompok CEF (`zf_cef.dll`, `ZFEmbedWeb.dll`, `ZFProxyWeb.dll`, `chrome_elf.dll`) plus `/mnt/SSD_Data/GAME/HSR/StarRail.exe`.
  - Pastikan setiap baris `[MISSING] ` hanyalah 3 simbol eksternal disk yang sah (`dxgi.dll!CreateDXGIFactory`, `d3d11.dll!D3D11CreateDevice`, `UnityPlayer.dll!UnityMain`) — **0 simbol OS hilang** (Review Focus #5).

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
git commit -m "test(m5-wave5a): add dinput8/UCRT/FallbackAfterDisk E2E fixture and 0-OS-missing gate on 35 non-CEF HSR plugins"
```

---

### Task 6: Gerbang Kualitas Penuh, Miri Penuh, Audit `AGENTS.md`, Laporan Wave 5A, & Final Review `pro`

**Files:**
- Create: `docs/superpowers/reports/2026-12-29-milestone5-wave5a-report.md`

**Interfaces:**
- Consumes: Task 1–5 (seluruh `b67339a..HEAD`)
- Produces:
  - Bukti verifikasi penuh Wave 5A (`cargo build --release`, `cargo test --workspace`, `cargo +nightly miri test -p portable-executable -p windows-runtime`, `cargo clippy --workspace --all-targets -- -D warnings`, `readelf -d target/release/win64-runner`, audit statis `AGENTS.md`).
  - Laporan Wave 5A + final whole-branch review `pro` atas `b67339a..HEAD` + 1 fix pass TDD bila ada temuan Critical/Important.

- [ ] **Step 1: Jalankan gerbang penuh & audit statis `AGENTS.md`**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
readelf -d target/release/win64-runner | head -n 10
```
Verifikasi juga: `0` `#[allow]`, `0` `.unwrap()`/`.expect()` di 4 crate inti, `0` kode OpenSSL/grafis/`libc` di 4 crate inti, `0` kebocoran `dolphin`/`shadow`, dan baris 1 copyright pada seluruh `.rs` baru.

- [ ] **Step 2: Tulis laporan Wave 5A & commit rencana + laporan**

```bash
git add docs/superpowers/plans/2026-12-29-milestone5-wave5a-non-cef-plugins-ucrt-fallback.md docs/superpowers/reports/2026-12-29-milestone5-wave5a-report.md
git commit -m "docs(m5-wave5a): record Wave 5A verification report and 0-OS-missing gate on 35 non-CEF plugins"
```

- [ ] **Step 3: Bangun review package `b67339a..HEAD`, kirim ke reviewer independen `pro`, dan eksekusi 1 fix pass TDD untuk seluruh Critical/Important**
