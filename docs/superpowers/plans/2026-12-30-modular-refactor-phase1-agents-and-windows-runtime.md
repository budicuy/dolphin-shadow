<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Rencana Implementasi Restrukturisasi Modular Fase 1 (`AGENTS.md` §10 & `crates/windows-runtime`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengunci aturan arsitektur multi-game & batas ukuran file pada `AGENTS.md` §10 serta menata ulang seluruh `crates/windows-runtime/src/` ke 5 sub-folder domain (`core/`, `sync/`, `input/`, `net_crypto/`, `symbols/`) dengan memecah semua file >1.000 baris dan menghapus 100% nama historis `wave*` di `windows-runtime` beserta pemanggilnya tanpa mengubah perilaku runtime.

**Architecture:** Refactor 100% *behavior-preserving* berbasis pemindahan modul domain (`<folder>/mod.rs`), pemecahan 4 file besar (`unwind.rs`, `window_types.rs`, `hid_gamepad.rs`, `symbol_registry.rs`), dan penggantian nama tabel simbol statis (`wave*_symbols.rs` → `symbols/catalog_*.rs`) beserta varian `SymbolId` dan konstruktor `SymbolRegistry` ke nama domain kanonik (`SymbolRegistry::full()`). Seluruh pemanggil lintas-crate di `linux-host`, `wayland-runner`, dan `executable-runner` diperbarui langsung pada setiap task tanpa menyisakan *shim* sementara `wave*`. *(Cakupan rencana ini adalah Fase 1 dari 5 fase dalam spec; Fase 2–5 akan disusun pada rencana terpisah per subsistem setelah Fase 1 mendarat bersih.)*

**Tech Stack:** Rust Edition 2024 (`#![no_std]` + `smallvec`), Cargo Workspace, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +nightly miri test`, `mold` linker.

**Spec:** [2026-12-30-multi-game-modular-architecture-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-multi-game-modular-architecture-design.md)

## Global Constraints

- Empat crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib tetap 100% `#![no_std]` tanpa `std`, tanpa `libc`, dan tanpa dependensi baru di luar `smallvec`.
- Setiap file `.rs` baru maupun yang diubah wajib diawali baris ke-1 persis: `// Copyright (c) budicuy by dolphin developer 2026`.
- Dilarang `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, `dead_code`, maupun kata `dolphin`/`shadow` di luar header baris ke-1 (selain 6 `assert!` negatif pada test yang sudah ada).
- Batas ukuran file `AGENTS.md` §10: soft target `<= 600` baris, hard cap `<= 1.000` baris kode produksi non-test, dan `<= 1.200` baris total file (termasuk test).
- Konvensi modul direktori Rust 2024: seluruh sub-folder memakai `<folder>/mod.rs`.
- Nol nama historis `wave*`, `m1..m9`, `phase*`, `round*`, `MILESTONE_*`, atau nama judul game (`starrail`) pada folder, file, modul, tipe, fungsi, konstanta, maupun test di dalam `crates/windows-runtime/` (istilah resmi ABI audio Win32 `WAVEFORMATEX`/`waveOut*`/`waveIn*` tetap sah).
- Dilarang menyentuh `dolphin-proton`, `/mnt/SSD_Data/GAME/HSR`, atau melakukan `git push`.

## Review Focus

1. **Kehilangan atau duplikasi simbol pada katalog `symbols/catalog_*.rs` (1.713 bernama + 110 ordinal):** Salah indeks saat menggabung `wave4a_symbols.rs` (2) + `wave4c_symbols.rs` (85) ke `SymbolId::SdkCrypto(0..87)` bisa menggeser resolusi simbol atau merusak keunikan — dikunci oleh unit test jumlah tepat & keunikan `O(n log n)` di Task 4 (`symbols/tests.rs`).
2. **Putusnya forwarding API-set (`api-ms-win-core-*`, `api-ms-win-crt-*`, `kernelbase`, `appmodel`, `downlevel-shell32`):** Pemindahan `canonicalize_library_name` ke `symbols/aliases.rs` tidak boleh mengubah normalisasi nama DLL — dikunci oleh unit test forwarding di Task 4 (`symbols/tests.rs`).
3. **Regresi layout ABI `#[repr(C)]` atau provenance Miri pada `unwind/`, `window_types/`, `hid_gamepad/`:** Pemecahan struct & `const _: () = assert!(size_of/offset_of!)` ke `abi.rs`/`mod.rs` harus tetap mempertahankan seluruh assert ABI dan lulus Miri 0 UB — dikunci oleh Miri terarah di Task 2 & Task 3 serta Miri penuh 120/120 di Task 5.
4. **Sisa pengidentifikasi `wave*` / `MILESTONE_ZERO` / `starrail` atau pelanggaran batas 1.000/1.200 baris di `windows-runtime`:** Refactor besar rawan menyisakan 1 konstanta atau 1 file melewati batas — dikunci oleh skrip audit otomatis di Task 5.
5. **Pecahnya re-export akar `windows_runtime::*` yang dipakai lintas crate:** Pemindahan file ke `core/`, `sync/`, `input/`, `net_crypto/`, `symbols/` tidak boleh merusak `pub use` di `windows-runtime/src/lib.rs` maupun impor di `linux-host`, `wayland-runner`, dan `executable-runner` — dikunci oleh `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings` di setiap task.

---

### Task 1: Perbarui `AGENTS.md` dengan Bagian Permanen `## 10`

**Files:**
- Modify: `AGENTS.md:50-68`

**Interfaces:**
- Consumes: Aturan permanen `AGENTS.md` §1–§9 dan Spec §6.
- Produces: Bagian `## 10. Arsitektur Direktori, Penamaan Domain/DLL, & Batas Ukuran File` pada `AGENTS.md` yang menjadi acuan audit otomatis Task 5 dan Fase 2–5.

- [ ] **Step 1: Verifikasi kondisi awal `AGENTS.md` belum memiliki bagian `## 10`**

Run: `grep -n "^## 10\." /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/AGENTS.md || echo "MISSING_SECTION_10"`
Expected: `MISSING_SECTION_10`

- [ ] **Step 2: Tambahkan `## 10. Arsitektur Direktori, Penamaan Domain/DLL, & Batas Ukuran File` di akhir `AGENTS.md`**

Tambahkan tepat setelah baris terakhir §9 pada `AGENTS.md` dengan 5 sub-poin wajib sesuai Spec §6:
1. Peta direktori kanonik 5 crate (`portable-executable`, `windows-runtime/{core,sync,input,net_crypto,symbols}`, `linux-host/{platform,runtime,ipc,win32/...}`, `executable-runner`, `wayland-runner/{backend/<subsistem>,win32/...}`) serta konvensi `<folder>/mod.rs`.
2. Invarian **1 rumah kanonik & 1 resolver publik (`resolve_<dll>_symbol`) per DLL**: DLL utama (> ~300 baris) di `win32/<dll>/mod.rs`; keluarga DLL terkait erat di folder domain (`msvcrt/`, `crypt32/`, `shell/`, `ole/`, `input_api/`); stub tipis di `win32/misc/` (dipromosikan ke folder sendiri bila bertumbuh); `vulkan-1.dll` di `backend/vulkan/` dan didaftarkan lewat `win32/mod.rs`.
3. Batas ukuran file: soft target `<= 600` baris, hard cap `<= 1.000` baris kode produksi non-test, hard cap `<= 1.200` baris total file (test besar wajib dipisah ke `tests.rs` atau `tests/`). Pengecualian resmi terbatas pada file generator mesin yang mencantumkan `//! @generated by scripts/...` pada baris ke-2 (seperti `crates/wayland-runner/src/backend/vulkan/thunks.rs`).
4. Larangan penamaan historis (`wave*`, `m1..m9`, `phase*`, `round*`, `MILESTONE_*`) dan nama judul game tertentu pada folder, file, modul, tipe, fungsi, konstanta, dan nama test di dalam `crates/`. Pengecualian eksplisit: istilah resmi ABI Win32 (`WAVEFORMATEX`, `waveOut*`, `waveIn*`), nama teknologi generik (`cef`, `dxvk`, `wayland`, `vulkan`, `pipewire`, `xinput`, `dinput8`, `hid`, `wasapi`, `ntsync`), serta string literal path menuju `fixtures/windows-m*` atau direktori uji lokal disk.
5. Alur baku ekspansi multi-game: klasifikasi `linux-host` vs `wayland-runner`, alokasi slot unik di `linux_host::win32::handles` (slot `0x32` dicadangkan untuk `dwrite_module_handle()` PE64 stub 4 KiB), registrasi 1 baris di `register_core_builtins`/`graphics_builtins`, entri katalog di `windows-runtime/src/symbols/`, serta TDD + Miri + Clippy `-D warnings`.

- [ ] **Step 3: Verifikasi isi `AGENTS.md` §10 dan kebersihan kata terlarang**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && grep -n "^## 10\." AGENTS.md && (grep -ni "\bwine\b" AGENTS.md && exit 1 || echo "OK_NO_FORBIDDEN_WORD")`
Expected: baris `## 10. Arsitektur Direktori, Penamaan Domain/DLL, & Batas Ukuran File` muncul dan `OK_NO_FORBIDDEN_WORD`.

- [ ] **Step 4: Commit perubahan `AGENTS.md`**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow
git add AGENTS.md
git commit -m "docs(agents): add §10 directory architecture, domain naming, and file size caps"
```

---

### Task 2: Tata `crates/windows-runtime/src/{core,sync,net_crypto}/` & Pecah `core/unwind/`

**Files:**
- Create: `crates/windows-runtime/src/core/mod.rs`
- Move: `nt_types.rs`, `handle_table.rs`, `virtual_memory.rs`, `module_table.rs`, `path.rs`, `unicode.rs`, `compat_config.rs`, `diagnostics.rs`, `trace_filter.rs` → `crates/windows-runtime/src/core/`
- Create (pecahan `unwind.rs` 1.202 baris):
  - `crates/windows-runtime/src/core/unwind/mod.rs` (`UNW_FLAG_*`, `UnwindHandlerKind`, `UnwindHandlerInfo`, `DispatcherContext`, `MAX_UNWIND_CHAIN_DEPTH`, `UnwindInfoHeader`, `UnwindCode`, `UnwindOp`, `CONTEXT_FULL`, `X64Context`, `UnwindError`, re-export `parser`/`step`)
  - `crates/windows-runtime/src/core/unwind/parser.rs` (`parse_unwind_header`, `parse_unwind_handler`)
  - `crates/windows-runtime/src/core/unwind/step.rs` (`unwind_frame`, `unwind_frame_at_offset`)
  - `crates/windows-runtime/src/core/unwind/tests.rs` (seluruh unit test dari `unwind.rs:896-1202`)
- Delete: `crates/windows-runtime/src/unwind.rs`
- Create: `crates/windows-runtime/src/sync/mod.rs`
- Move: `ntsync.rs`, `iocp_types.rs`, `service_table.rs`, `device_namespace.rs` → `crates/windows-runtime/src/sync/`
- Create: `crates/windows-runtime/src/net_crypto/mod.rs`
- Move: `net_types.rs`, `crypto_types.rs`, `cert_pem.rs`, `crt_helpers.rs` → `crates/windows-runtime/src/net_crypto/`
- Modify: `crates/windows-runtime/src/lib.rs`, `crates/windows-runtime/src/symbol_registry.rs` (impor internal bila ada), dan seluruh pemanggil jalur modul `windows_runtime::{nt_types,handle_table,virtual_memory,module_table,path,unicode,compat_config,diagnostics,trace_filter,unwind,ntsync,iocp_types,service_table,device_namespace,net_types,crypto_types,cert_pem,crt_helpers}` di `crates/linux-host/`, `crates/wayland-runner/`, `crates/executable-runner/`.

**Interfaces:**
- Consumes: Aturan header baris-1 dan `<folder>/mod.rs` dari Task 1.
- Produces:
  - `pub mod core;` (berisi `nt_types`, `handle_table`, `virtual_memory`, `module_table`, `path`, `unicode`, `compat_config`, `diagnostics`, `trace_filter`, `unwind`)
  - `pub mod sync;` (berisi `ntsync`, `iocp_types`, `service_table`, `device_namespace`)
  - `pub mod net_crypto;` (berisi `net_types`, `crypto_types`, `cert_pem`, `crt_helpers`)
  - Seluruh re-export tipe akar di `crates/windows-runtime/src/lib.rs` tetap identik persis.

- [ ] **Step 1: Pindahkan 17 file non-pecahan ke `core/`, `sync/`, `net_crypto/` menggunakan `git mv` dan buat `mod.rs` masing-masing**

Pastikan setiap `mod.rs` diawali `// Copyright (c) budicuy by dolphin developer 2026` dan mendeklarasikan `pub mod <nama>;` yang tepat sesuai daftar di atas.

- [ ] **Step 2: Pecah `unwind.rs` (1.202 baris) menjadi `core/unwind/{mod,parser,step,tests}.rs`**

- `mod.rs` (`<= 520` baris): deklarasi `mod parser; mod step; #[cfg(test)] mod tests;`, re-export `pub use parser::{parse_unwind_handler, parse_unwind_header}; pub use step::{unwind_frame, unwind_frame_at_offset};`, konstanta, enum, dan struct ABI `X64Context` beserta compile-time `size_of`/`offset_of!` asserts.
- `parser.rs` (`<= 140` baris): `parse_unwind_handler` & `parse_unwind_header`.
- `step.rs` (`<= 300` baris): `unwind_frame` & `unwind_frame_at_offset` + helper privat.
- `tests.rs` (`<= 330` baris): seluruh 7 test `unwind::tests::*` dengan `use super::*;`.
- Hapus `crates/windows-runtime/src/unwind.rs`.

- [ ] **Step 3: Perbarui `crates/windows-runtime/src/lib.rs` serta impor internal & lintas-crate**

- Ganti `pub mod nt_types;` dkk. di `crates/windows-runtime/src/lib.rs` menjadi `pub mod core; pub mod net_crypto; pub mod sync;` dan arahkan `pub use` akar ke `core::*`, `sync::*`, `net_crypto::*`.
- Perbarui seluruh `crate::nt_types` / `windows_runtime::nt_types` (dan 17 modul lainnya di `core`/`sync`/`net_crypto`) di `crates/windows-runtime/`, `crates/linux-host/`, `crates/wayland-runner/`, dan `crates/executable-runner/` menjadi jalur domain kanonik (`windows_runtime::core::*`, `windows_runtime::sync::*`, `windows_runtime::net_crypto::*`).

- [ ] **Step 4: Verifikasi kompilasi, unit/E2E test, Clippy, Miri terarah, dan batas ukuran file**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo test --workspace -- --test-threads=1 && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p windows-runtime --lib -- core::unwind && \
wc -l crates/windows-runtime/src/core/unwind/*.rs
```
Expected:
- `cargo test --workspace`: **518 passed, 0 failed** (1 ignored).
- `cargo clippy`: **0 warnings**.
- Miri `core::unwind`: **7 passed, 0 failed (0 UB)**.
- Semua file `core/unwind/*.rs` berada jauh di bawah `1.000` baris.

- [ ] **Step 5: Commit Task 2**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow
git add -A crates/
git commit -m "refactor(windows-runtime): organize core, sync, and net_crypto modules and split unwind"
```

---

### Task 3: Tata `crates/windows-runtime/src/input/` & Pecah `window_types/` + `hid_gamepad/`

**Files:**
- Create: `crates/windows-runtime/src/input/mod.rs`
- Move: `input_fabric.rs`, `cursor_bitmap.rs`, `xinput_types.rs` → `crates/windows-runtime/src/input/`
- Create (pecahan `window_types.rs` 1.098 baris):
  - `crates/windows-runtime/src/input/window_types/mod.rs` (konstanta `WS_*`/`GWL_*`/`PM_*`/`WM_*`/`RIM_*`/`MOUSE_MOVE_RELATIVE`, `PointLayout`, `MsgLayout`, `WindowHandle`, `RectLayout`, re-export `queue`/`registry`)
  - `crates/windows-runtime/src/input/window_types/queue.rs` (`RawMouseEvent`, `RawMouseQueue`, `MessageQueue`, `KeyStateTable`)
  - `crates/windows-runtime/src/input/window_types/registry.rs` (`WindowClassRecord`, `WindowRecord`, `WindowRegistry`)
  - `crates/windows-runtime/src/input/window_types/tests.rs` (seluruh unit test dari `window_types.rs:767-1098`)
- Delete: `crates/windows-runtime/src/window_types.rs`
- Create (pecahan `hid_gamepad.rs` 1.256 baris):
  - `crates/windows-runtime/src/input/hid_gamepad/mod.rs` (konstanta `MAX_GAMEPAD_SLOTS`..`HID_USAGE_GAMEPAD`, `CanonicalGamepadState`, `assign_universal_hid_ids`, `format_hid_device_path`, `project_xinput_state`, `project_dinput_joystate`, `project_dinput_joystate2`, `validate_dinput_instance_size`, re-export `abi`/`codec`)
  - `crates/windows-runtime/src/input/hid_gamepad/abi.rs` (`DiMouseStateLayout`..`HidUsageAndPageLayout` beserta seluruh compile-time `size_of`/`offset_of!` asserts)
  - `crates/windows-runtime/src/input/hid_gamepad/codec.rs` (`encode_hid_input_report`, `decode_hid_output_rumble`, `canonical_hid_caps`, `canonical_hid_button_caps`, `canonical_hid_value_caps`, `decode_hid_data`, `decode_hid_usage_value`, `decode_hid_scaled_usage_value`, `decode_hid_usages_ex`)
  - `crates/windows-runtime/src/input/hid_gamepad/tests.rs` (seluruh unit test dari `hid_gamepad.rs:1088-1256`)
- Delete: `crates/windows-runtime/src/hid_gamepad.rs`
- Modify: `crates/windows-runtime/src/lib.rs`, pemanggil `windows_runtime::{input_fabric,cursor_bitmap,xinput_types,window_types,hid_gamepad}` di `crates/linux-host/`, `crates/wayland-runner/`, `crates/executable-runner/`.

**Interfaces:**
- Consumes: `core/` dari Task 2 (`crate::core::nt_types` bila dirujuk).
- Produces:
  - `pub mod input;` (berisi `input_fabric`, `cursor_bitmap`, `xinput_types`, `window_types`, `hid_gamepad`)
  - Seluruh re-export tipe akar `input` di `crates/windows-runtime/src/lib.rs` tetap utuh.

- [ ] **Step 1: Pindahkan `input_fabric.rs`, `cursor_bitmap.rs`, `xinput_types.rs` ke `crates/windows-runtime/src/input/` dan buat `input/mod.rs`**

Header baris ke-1 wajib `// Copyright (c) budicuy by dolphin developer 2026`.

- [ ] **Step 2: Pecah `window_types.rs` (1.098 baris) menjadi `input/window_types/{mod,queue,registry,tests}.rs`**

- `mod.rs` (`<= 220` baris), `queue.rs` (`<= 260` baris), `registry.rs` (`<= 360` baris), `tests.rs` (`<= 350` baris).
- Re-export seluruh tipe publik di `input/window_types/mod.rs` sehingga `windows_runtime::input::window_types::*` identik dengan `window_types.rs` lama.
- Hapus `crates/windows-runtime/src/window_types.rs`.

- [ ] **Step 3: Pecah `hid_gamepad.rs` (1.256 baris) menjadi `input/hid_gamepad/{mod,abi,codec,tests}.rs`**

- `mod.rs` (`<= 340` baris), `abi.rs` (`<= 580` baris, mempertahankan seluruh `const _: () = assert!` ukuran & offset), `codec.rs` (`<= 240` baris), `tests.rs` (`<= 200` baris).
- Re-export seluruh tipe/fungsi publik dari `abi` dan `codec` di `input/hid_gamepad/mod.rs`.
- Hapus `crates/windows-runtime/src/hid_gamepad.rs`.

- [ ] **Step 4: Perbarui `crates/windows-runtime/src/lib.rs` dan seluruh impor lintas-crate `windows_runtime::{input_fabric,cursor_bitmap,xinput_types,window_types,hid_gamepad}` → `windows_runtime::input::*`**

- [ ] **Step 5: Verifikasi test workspace, Clippy, Miri terarah `input::*`, dan batas ukuran file**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo test --workspace -- --test-threads=1 && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p windows-runtime --lib -- input:: && \
wc -l crates/windows-runtime/src/input/window_types/*.rs crates/windows-runtime/src/input/hid_gamepad/*.rs
```
Expected:
- `cargo test --workspace`: **518 passed, 0 failed** (1 ignored).
- `cargo clippy`: **0 warnings**.
- Miri `input::`: seluruh test `input_fabric`, `cursor_bitmap`, `xinput_types`, `window_types`, `hid_gamepad` PASS (**0 UB**).
- Setiap file di bawah `600` baris.

- [ ] **Step 6: Commit Task 3**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow
git add -A crates/
git commit -m "refactor(windows-runtime): organize input domain and split window_types and hid_gamepad"
```

---

### Task 4: Tata `crates/windows-runtime/src/symbols/` & Eliminasi Total Nama `wave*` di `windows-runtime` + Pemanggilnya

**Files:**
- Create:
  - `crates/windows-runtime/src/symbols/mod.rs` (re-export `AuditedSymbol`, `ImportAuditReport`, `OrdinalSymbolEntry`, `SymbolEntry`, `SymbolId`, `SymbolRegistry`, `SymbolStatus`, dan konstanta tabel kanonik tanpa awalan `WAVE_`/`MILESTONE_`)
  - `crates/windows-runtime/src/symbols/types.rs` (`SymbolId` dengan varian domain `OsCore`, `OsCoreOrdinal`, `NetMedia`, `NetMediaOrdinal`, `InputXInput`, `InputXInputOrdinal`, `SdkCrypto`, `SdkCryptoOrdinal`, `CrtPlugins`, `BrowserGui`, `BrowserGuiOrdinal` + `OrdinalSymbolEntry`, `SymbolEntry`, `SymbolStatus`, `AuditedSymbol`, `ImportAuditReport`)
  - `crates/windows-runtime/src/symbols/aliases.rs` (`canonicalize_library_name` + helper perbandingan ASCII case-insensitive)
  - `crates/windows-runtime/src/symbols/catalog_base.rs` (`MINIMAL_SYMBOLS` 24, `CRT_CORE_SYMBOLS` 69, `THREADS_VM_SYMBOLS` 98, `SEH_CORE_SYMBOLS` 104)
  - `crates/windows-runtime/src/symbols/catalog_graphics.rs` (`DXVK_PREP_SYMBOLS` 195, `GRAPHICS_EXTRA_SYMBOLS` 46, `GRAPHICS_BASE_SYMBOLS` 241)
  - `crates/windows-runtime/src/symbols/catalog_os_core.rs` (dari `wave3a_symbols.rs`: `OS_CORE_EXTRA_SYMBOLS` 361, `OS_CORE_ORDINALS` 16)
  - `crates/windows-runtime/src/symbols/catalog_net_media.rs` (dari `wave3b_symbols.rs`: `NET_MEDIA_EXTRA_SYMBOLS` 259, `NET_MEDIA_ORDINALS` 44)
  - `crates/windows-runtime/src/symbols/catalog_input_xinput.rs` (dari `wave3c_symbols.rs`: `INPUT_XINPUT_EXTRA_SYMBOLS` 27, `INPUT_XINPUT_ORDINALS` 18)
  - `crates/windows-runtime/src/symbols/catalog_sdk_crypto.rs` (gabungan `wave4a_symbols.rs` 2 + `wave4c_symbols.rs` 85 → `LOADER_EXT_EXTRA_SYMBOLS` 2 `SdkCrypto(0..2)` + `SDK_CRYPTO_EXTRA_SYMBOLS` 85 `SdkCrypto(2..87)` + `SDK_CRYPTO_ORDINALS` 12)
  - `crates/windows-runtime/src/symbols/catalog_crt_plugins.rs` (dari `wave5a_symbols.rs`: `CRT_PLUGINS_EXTRA_SYMBOLS` 272)
  - `crates/windows-runtime/src/symbols/catalog_browser_gui.rs` (dari `wave5b_symbols.rs`: `BROWSER_GUI_EXTRA_SYMBOLS` 464, `BROWSER_GUI_ORDINALS` 20)
  - `crates/windows-runtime/src/symbols/registry.rs` (`SymbolRegistry` + array komposit `OS_CORE_SYMBOLS`..`FULL_SYMBOLS` & `FULL_ALL_ORDINALS` + konstruktor `minimal()`, `crt_core()`, `threads_vm()`, `seh_core()`, `dxvk_prep()`, `graphics_base()`, `os_core()`, `net_media()`, `input_xinput()`, `loader_ext()`, `sdk_crypto()`, `crt_plugins()`, **`full()`** + `entries`, `ordinal_entries`, `resolve`, `resolve_ordinal`, `audit_imports`)
  - `crates/windows-runtime/src/symbols/tests.rs` (seluruh unit test dari `symbol_registry.rs:1850-2499`, diganti namanya bebas `wave*`/`milestone_zero`/`starrail`, termasuk: `symbol_registry_os_core_resolves_ordinals_and_extended_win32_symbols`, `symbol_registry_full_resolves_all_1713_named_and_110_ordinals_without_duplicates`, `symbol_registry_canonicalizes_appmodel_and_downlevel_shell32`)
- Delete: `crates/windows-runtime/src/symbol_registry.rs`, `wave3a_symbols.rs`, `wave3b_symbols.rs`, `wave3c_symbols.rs`, `wave4a_symbols.rs`, `wave4c_symbols.rs`, `wave5a_symbols.rs`, `wave5b_symbols.rs`
- Modify:
  - `crates/windows-runtime/src/lib.rs` (ganti `pub mod symbol_registry; pub mod wave*_symbols;` → `pub mod symbols;` dan re-export publik kanonik tanpa `WAVE_*_SYMBOLS`)
  - Seluruh pemanggil `windows_runtime::symbol_registry` dan `SymbolRegistry::{milestone_zero,wave_*}` di `crates/linux-host/`, `crates/wayland-runner/`, `crates/executable-runner/` (mis. `wave_five_b()` → `full()`, `wave_five_a()` → `crt_plugins()`, `wave_four_c()` → `sdk_crypto()`, `wave_three_b()` → `net_media()`, `wave_two_b()` → `graphics_base()`, `wave_two_a()` → `dxvk_prep()`, `wave_one_c()` → `seh_core()`, `wave_one_b()` → `threads_vm()`, `wave_one_a()` → `crt_core()`, `milestone_zero()` → `minimal()`).

**Interfaces:**
- Consumes: `portable_executable::{ImportTable, RelativeVirtualAddress, SymbolLookup}` dan `smallvec::SmallVec`.
- Produces:
  - `windows_runtime::symbols::{SymbolRegistry, SymbolId, SymbolEntry, OrdinalSymbolEntry, SymbolStatus, AuditedSymbol, ImportAuditReport}`
  - `SymbolRegistry::full() -> Self` (1.713 named + 110 ordinals)
  - `SymbolRegistry::canonicalize_library_name(lowercase_library: &str) -> &str`

- [ ] **Step 1: Buat `symbols/types.rs` dan `symbols/aliases.rs`**

- Pindahkan `SymbolId` ke `types.rs`, ganti seluruh varian `Wave*` menjadi `OsCore(u16)`, `OsCoreOrdinal(u16)`, `NetMedia(u16)`, `NetMediaOrdinal(u16)`, `InputXInput(u16)`, `InputXInputOrdinal(u16)`, `SdkCrypto(u16)`, `SdkCryptoOrdinal(u16)`, `CrtPlugins(u16)`, `BrowserGui(u16)`, `BrowserGuiOrdinal(u16)`.
- Pindahkan `canonicalize_library_name` dan helper ASCII lowercase ke `aliases.rs` (pastikan seluruh aturan forwarding `api-ms-win-core-*`, `api-ms-win-crt-*`, `api-ms-win-security-*`, `api-ms-win-appmodel-*`, `api-ms-win-downlevel-shell32-*`, `ext-ms-win-ntuser-*`, `kernelbase.dll`, `combase.dll`, `security.dll` tetap 100% identik).

- [ ] **Step 2: Buat 8 file katalog (`catalog_base.rs`, `catalog_graphics.rs`, `catalog_os_core.rs`, `catalog_net_media.rs`, `catalog_input_xinput.rs`, `catalog_sdk_crypto.rs`, `catalog_crt_plugins.rs`, `catalog_browser_gui.rs`)**

- Pastikan setiap file mempertahankan 100% isi entri simbol dan ordinal secara eksak (hanya mengganti nama varian `SymbolId::Wave*` → varian domain baru dan nama konstanta bebas `WAVE_`/`MILESTONE_`).
- Pada `catalog_sdk_crypto.rs`: gabungkan 2 entri `wave4a_symbols.rs` sebagai `SdkCrypto(0..2)` (`LOADER_EXT_EXTRA_SYMBOLS`) dan 85 entri `wave4c_symbols.rs` sebagai `SdkCrypto(2..87)` (`SDK_CRYPTO_EXTRA_SYMBOLS`) plus 12 ordinal (`SDK_CRYPTO_ORDINALS`).

- [ ] **Step 3: Buat `symbols/registry.rs`, `symbols/mod.rs`, dan `symbols/tests.rs`**

- Pindahkan konstruksi slice komposit (`OS_CORE_SYMBOLS`, `NET_MEDIA_SYMBOLS`, `INPUT_XINPUT_SYMBOLS`, `LOADER_EXT_SYMBOLS`, `SDK_CRYPTO_SYMBOLS`, `CRT_PLUGINS_SYMBOLS`, `FULL_SYMBOLS`, beserta `*_ALL_ORDINALS`) dan `impl SymbolRegistry` ke `registry.rs`.
- Pindahkan seluruh 17 unit test ke `symbols/tests.rs` dan ganti 14 nama test yang mengandung `milestone_zero`/`wave_*`/`starrail` menjadi nama domain (`symbol_registry_resolves_all_twenty_four_minimal_symbols`, `symbol_registry_resolves_crt_core_kernel32_and_msvcrt_symbols`, `symbol_registry_resolves_all_ninety_eight_threads_vm_symbols`, `symbol_registry_resolves_all_one_hundred_four_seh_core_symbols`, `symbol_registry_resolves_all_one_hundred_ninety_five_dxvk_prep_symbols`, `symbol_registry_resolves_all_two_hundred_forty_one_graphics_base_symbols`, `symbol_registry_os_core_resolves_ordinals_and_extended_win32_symbols`, `symbol_registry_net_media_resolves_all_named_and_ordinals_without_duplicates`, `symbol_registry_input_xinput_covers_net_media_plus_six_os_and_xinput`, `symbol_registry_loader_ext_forwards_kernelbase_security_ntuser_and_resolves_extras`, `symbol_registry_sdk_crypto_resolves_all_977_named_and_90_ordinals_without_duplicates`, `symbol_registry_crt_plugins_forwards_ucrt_and_resolves_all_1249_named_without_duplicates`, `symbol_registry_full_resolves_all_1713_named_and_110_ordinals_without_duplicates`, `symbol_registry_canonicalizes_appmodel_and_downlevel_shell32`), pastikan mencakup:
  - Jumlah tepat: `minimal()` = 24, `crt_core()` = 69, `threads_vm()` = 98, `seh_core()` = 104, `dxvk_prep()` = 195, `graphics_base()` = 241, `os_core()` = 602 + 16 ord, `net_media()` = 861 + 60 ord, `input_xinput()` = 888 + 78 ord, `loader_ext()` = 890 + 78 ord, `sdk_crypto()` = 977 + 90 ord, `crt_plugins()` = 1.249 + 90 ord, **`full()` = 1.713 named + 110 ordinals tanpa duplikasi** (termasuk `SdkCrypto(0..87)` unik semua).
  - Forwarding `api-ms-win-core-*`, `api-ms-win-crt-*`, `kernelbase.dll`, `api-ms-win-appmodel-*`, `api-ms-win-downlevel-shell32-*`.
- Hapus 8 file lama (`symbol_registry.rs` dan `wave*_symbols.rs`).

- [ ] **Step 4: Perbarui `crates/windows-runtime/src/lib.rs` dan seluruh pemanggil `symbol_registry` / `SymbolRegistry::wave_*` di seluruh workspace**

- Perbarui seluruh impor `windows_runtime::symbol_registry` → `windows_runtime::symbols` (dan `linux_host/src/lib.rs:103`) serta panggilan konstruktor `wave_*` / `milestone_zero` di `linux-host`, `wayland-runner`, dan `executable-runner`.

- [ ] **Step 5: Verifikasi test workspace, Clippy, dan Miri terarah `symbols::tests`**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo test --workspace -- --test-threads=1 && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p windows-runtime --lib -- symbols::tests::symbol_registry_canonicalizes_appmodel symbols::tests::symbol_registry_resolves_all_twenty_four_minimal symbols::tests::symbol_registry_forwards_api_ms_win_core
```
Expected:
- `cargo test --workspace`: **518 passed, 0 failed** (1 ignored).
- `cargo clippy`: **0 warnings**.
- Miri terarah `symbols`: PASS (**0 UB**).

- [ ] **Step 6: Commit Task 4**

```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow
git add -A crates/
git commit -m "refactor(windows-runtime): split symbols catalog into domain modules and remove all wave names"
```

---

### Task 5: Gerbang Audit & Verifikasi Penuh Fase 1 (`AGENTS.md` §1–§10 & Full Miri)

**Files:**
- Verify (read-only audit): `AGENTS.md`, `crates/windows-runtime/**`, `crates/portable-executable/**`, `target/release/win64-runner`, `target/release/win64-wayland-runner`

**Interfaces:**
- Consumes: Hasil Task 1–4.
- Produces: Bukti verifikasi segar 100% lulus untuk penutupan Fase 1 sebelum lanjut menulis rencana Fase 2 (`linux-host` fondasi).

- [ ] **Step 1: Jalankan audit otomatis batas ukuran file, header baris-1, nol `#[allow]`, nol `.unwrap()`/`.expect()`, dan nol pengidentifikasi `wave*`/`MILESTONE_*`/`starrail` di `crates/windows-runtime/`**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && python3 -c '
import glob, re

header = "// Copyright (c) budicuy by dolphin developer 2026"
files = sorted(glob.glob("crates/windows-runtime/src/**/*.rs", recursive=True))
bad_hdr, over_prod, over_tot, bad_name, bad_ident, allows, unwraps = [], [], [], [], [], [], []
# Hanya nama file/folder & pengidentifikasi kode Rust (mengabaikan komentar & string literal).
wave_re = re.compile(r"\b(wave[0-9a-z_]*|milestone_[a-z0-9_]*|starrail[a-z0-9_]*|zfgamebrowser[a-z0-9_]*)\b", re.IGNORECASE)
allow_wave_abi = {"waveformat", "waveout", "wavein"}

for p in files:
    if re.search(r"wave|milestone|starrail", p, re.IGNORECASE):
        bad_name.append(p)
    lines = open(p, encoding="utf-8").read().splitlines()
    if not lines or lines[0] != header:
        bad_hdr.append(p)
    total = len(lines)
    test_idx = next((i for i, l in enumerate(lines) if l.strip() == "#[cfg(test)]"), total)
    prod = 0 if p.endswith("tests.rs") else test_idx
    if prod > 1000:
        over_prod.append((p, prod))
    if total > 1200:
        over_tot.append((p, total))
    for i, l in enumerate(lines, 1):
        code = l.split("//", 1)[0]
        if re.search(r"#!?\[\s*allow\s*\(", code):
            allows.append((p, i, l.strip()))
        if re.search(r"\.(unwrap|expect)\s*\(", code):
            unwraps.append((p, i, l.strip()))
        code_no_str = re.sub(r"\"([^\"\\]|\\.)*\"", "", code)
        for m in wave_re.finditer(code_no_str):
            tok = m.group(0).lower()
            if not any(tok.startswith(ok) for ok in allow_wave_abi):
                bad_ident.append((p, i, m.group(0)))

print("windows-runtime files:", len(files))
print("bad_hdr:", bad_hdr)
print("over_prod (>1000):", over_prod)
print("over_tot (>1200):", over_tot)
print("bad_name:", bad_name)
print("bad_ident:", bad_ident[:20], "total:", len(bad_ident))
print("allows:", allows)
print("unwraps:", unwraps)
assert not (bad_hdr or over_prod or over_tot or bad_name or bad_ident or allows or unwraps), "PHASE 1 AUDIT FAILED"
print("PHASE 1 AUDIT: 100% PASS")
'
```
Expected: `PHASE 1 AUDIT: 100% PASS` (seluruh list kosong `[]`, `total: 0`).

- [ ] **Step 2: Jalankan verifikasi penuh workspace (`test`, `clippy`, `release build`, dan cek statis `win64-runner`)**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo test --workspace -- --test-threads=1 && \
cargo clippy --workspace --all-targets -- -D warnings && \
RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release --workspace && \
(readelf -d target/release/win64-runner | grep -E "NEEDED|dynamic" && exit 1 || echo "win64-runner: 100% static")
```
Expected: **518 passed, 0 failed**, **0 warnings**, build release sukses, `win64-runner: 100% static`.

- [ ] **Step 3: Jalankan Miri penuh pada `portable-executable` & `windows-runtime`**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: **120 passed, 0 failed (0 UB)** (`portable-executable` 22/22, `windows-runtime` 98/98). *(Catatan: jalankan dengan timeout memadai karena test keunikan simbol penuh di bawah Miri memakan waktu beberapa menit.)*
