<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Rencana Implementasi Restrukturisasi Modular Fase 3 (`crates/linux-host/src/win32/` & Eliminasi Total `*_wave*` di `linux-host`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menyatukan seluruh 20 file DLL akar di `crates/linux-host/src/` (`40.539` baris) ke pohon kanonik `crates/linux-host/src/win32/` (`handles.rs`, `mod.rs`, `kernel32/`, `ntdll/`, `advapi32/`, `msvcrt/`, `ws2_32/`, `crypt32/`, `dwrite/`, `shell/`, `misc/`), memusatkan 63 slot `BUILTIN_*_HANDLE` (`0x01..0x3F`) di `win32::handles` dengan unit test keunikan, memecah seluruh *god files* ke batas `<= 1.000` baris produksi / `<= 1.200` total, dan menghapus 100% file serta pengidentifikasi `*_wave*` di `crates/linux-host/` secara *behavior-preserving*.

**Architecture:** Refactor bertahap per domain DLL menggunakan pola `<folder>/mod.rs` (1 rumah kanonik & 1 resolver publik `resolve_<dll>_symbol` per DLL). `win32/handles.rs` menjadi satu-satunya sumber kebenaran `BUILTIN_*_HANDLE` lintas `linux-host` dan `wayland-runner` (slot `0x32` dicadangkan khusus `dwrite_module_handle()` berbasis `DWRITE_PE_STUB` PE64 4 KiB valid di `win32/dwrite/mod.rs`). Seluruh `*_wave*.rs` dan file monolitik (`win64_api.rs`, `kernel32_wave3a.rs`, `iocp_threadpool_api.rs`, `ws2_32_api.rs`, `dwrite_com.rs`, `truetype.rs`, `msvcrt_api.rs`, `crypto_wintrust_api.rs`, `os_builtins_wave3a.rs`, `dxvk_support_api.rs`, `cef_os_wave5b.rs`, dll.) dibubarkan setelah tiap sub-domain lulus test workspace & Clippy.

**Tech Stack:** Rust Edition 2024 (`#![no_std]` + `smallvec`), raw Linux x86-64 syscalls, `/dev/ntsync`, `cargo clippy --workspace --all-targets -- -D warnings`, `mold` linker.

**Spec:** [2026-12-30-multi-game-modular-architecture-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-multi-game-modular-architecture-design.md)

## Global Constraints

- `crates/linux-host` wajib tetap `#![no_std]` tanpa `std`, tanpa `libc`, dan tanpa dependensi baru di luar `smallvec`.
- Setiap file `.rs` baru maupun diubah wajib diawali baris ke-1 persis: `// Copyright (c) budicuy by dolphin developer 2026`.
- Nol `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, `dead_code`, maupun kata `dolphin`/`shadow` di luar header baris ke-1.
- Batas ukuran file `AGENTS.md` §10: soft target `<= 600` baris, hard cap `<= 1.000` baris kode produksi non-test, `<= 1.200` baris total file (termasuk `#[cfg(test)]`).
- Konvensi `<folder>/mod.rs` di seluruh sub-folder.
- **1 rumah kanonik & 1 resolver publik (`resolve_<dll>_symbol`) per DLL**; `dwrite.dll` wajib mempertahankan `DWRITE_PE_STUB` (4 KiB PE64 valid) dan `dwrite_module_handle()`.
- **Nol** bentrok slot `BUILTIN_*_HANDLE` (`0x01..=0x3F`) lintas `linux-host` dan `wayland-runner`.
- `platform/` wajib tetap bebas impor ke `win32/`.
- Nol nama historis `wave*`, `m1..m9`, `phase*`, `round*`, `MILESTONE_*` pada nama file, folder, modul, fungsi, konstanta, dan test di `crates/linux-host/` (kecuali istilah resmi ABI audio Win32 `WAVEFORMATEX`/`waveOut*`/`waveIn*` dan string literal path fixture/game bila ada).
- Dilarang menyentuh `dolphin-proton`, `/mnt/SSD_Data/GAME/HSR`, atau melakukan `git push`.

## Review Focus

1. **Bentrok atau pergeseran nilai `BUILTIN_*_HANDLE` (63 slot `0x01..=0x3F`, slot `0x32` `dwrite_module_handle()`):** Semua nilai heksadesimal harus identik persis dengan baseline `a10cd42` — dikunci unit test keunikan di `win32/handles.rs`.
2. **Rusaknya `DWRITE_PE_STUB` (PE64 valid 4 KiB) saat memindahkan `dwrite_module_handle()` ke `win32/dwrite/mod.rs`:** Chromium memanggil `PEImage::VerifyMagic` pada handle tersebut — dikunci unit test `dwrite_module_handle_points_to_valid_minimal_pe64_header`.
3. **Kehilangan simbol saat menggabung resolver multi-wave (`kernel32`, `advapi32`, `ntdll`, `ws2_32`, `crypt32`, `bcrypt`, `shell32`, `shlwapi`, `winmm`, `secur32`, `iphlpapi`, `setupapi`, `version`, `dbghelp`, `hid`, `imm32`, `propsys`, `userenv`, `wininet`):** Resolver gabungan harus men-dispatch 100% nama & ordinal yang sama dengan urutan prioritas identik — dikunci oleh seluruh 216+ unit test `linux-host` & 36 E2E `executable-runner` (termasuk audit `0 missing`).
4. **Duplikasi static state per-DLL (`REGISTRY_STATE`, `DWRITE_STATE`, `CRYPTO_STORE`, `SOCKET_TABLE`, `IOCP_TABLE`, `TIMER_TABLE`, `CRT_FILES`, dll.):** Pemecahan modul wajib mempertahankan tepat 1 instance static per tabel.
5. **Batas ukuran file & kebersihan akar `crates/linux-host/src/`:** Di akhir Task 8, `crates/linux-host/src/` hanya berisi `lib.rs`, `platform/`, `runtime/`, `ipc/`, `win32/`, nol file `*_wave*`, nol file >1.000 prod / >1.200 total, `0` warning Clippy, `win64-runner` 100% statis.

---

### Task 1: Buat `win32/handles.rs` (63 Slot Tunggal Lintas-Crate) & `win32/mod.rs`

**Files:**
- Create: `crates/linux-host/src/win32/handles.rs` (seluruh 63 konstanta `BUILTIN_*_HANDLE` `0x01..=0x3F`, catatan slot `0x32` untuk `dwrite_module_handle()`, `ALL_BUILTIN_HANDLES`, unit test keunikan & rentang)
- Create: `crates/linux-host/src/win32/mod.rs`
- Modify: `crates/linux-host/src/lib.rs`, `crates/wayland-runner/src/{user32_api,gdi32_api,vulkan_bridge,ole_com_api,winhttp_api,xinput_api,setupapi_hid_api,dinput8_api,hid_api}.rs` (arahkan ke `linux_host::win32::handles::*`)

- [ ] **Step 1:** Buat `win32/handles.rs` berisi seluruh 63 slot `0x01..=0x3F` identik persis + test `builtin_handles_are_unique_and_non_zero`.
- [ ] **Step 2:** Buat `win32/mod.rs`, perbarui `lib.rs`, arahkan 7 handle milik `wayland-runner` untuk merujuk `linux_host::win32::handles::*`.
- [ ] **Step 3:** Verifikasi `cargo test --workspace -- --test-threads=1` (519 pass, 0 fail) & `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 4:** Commit `refactor(linux-host): centralize all 63 BUILTIN_*_HANDLE slots in win32/handles`.

---

### Task 2: Tata `win32/dwrite/` (`dwrite_com.rs` + `truetype.rs` + `DWRITE_PE_STUB`)

**Files:**
- Create: `crates/linux-host/src/win32/dwrite/{mod,factory,font_face,glyph_run,tests}.rs`
- Create: `crates/linux-host/src/win32/dwrite/truetype/{mod,cmap,glyf,rasterizer,tests}.rs`
- Delete: `crates/linux-host/src/dwrite_com.rs`, `crates/linux-host/src/truetype.rs`
- Modify: `crates/linux-host/src/cef_thin_modules_wave5b.rs` (hapus `DWRITE_PE_STUB`/`dwrite_module_handle`/`resolve_dwrite_symbol` yang sudah pindah), `crates/linux-host/src/win32/mod.rs`, `crates/linux-host/src/runtime/image_loader.rs`.

- [ ] **Step 1:** Pecah `truetype.rs` (`1.326` baris) menjadi `win32/dwrite/truetype/{mod,cmap,glyf,rasterizer,tests}.rs` (`<= 600` baris/file).
- [ ] **Step 2:** Pecah `dwrite_com.rs` (`3.032` baris) menjadi `win32/dwrite/{mod,factory,font_face,glyph_run,tests}.rs` (`<= 900` baris/file) termasuk `DWRITE_PE_STUB` 4 KiB & `dwrite_module_handle()` & `resolve_dwrite_symbol`.
- [ ] **Step 3:** Hapus `dwrite_com.rs` dan `truetype.rs`, perbarui `image_loader.rs` & `cef_thin_modules_wave5b.rs`.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 5:** Commit `refactor(linux-host): consolidate dwrite and truetype under win32/dwrite`.

---

### Task 3: Tata `win32/misc/` (DLL Pendukung Tipis, `opengl32`, `dinput8` Fallback, `desktop_stubs`)

**Files:**
- Create: `crates/linux-host/src/win32/misc/{mod,secur32,iphlpapi,setupapi_base,version,cfgmgr32,winmm,system_stubs,desktop_stubs,tests}.rs`
- Delete: `crates/linux-host/src/media_stubs_wave3b.rs`, `crates/linux-host/src/thin_modules_wave4c.rs`, `crates/linux-host/src/cef_thin_modules_wave5b.rs`
- Modify: `crates/linux-host/src/{os_builtins_wave3a,os_wave5a,dxvk_support_api,cef_os_wave5b}.rs` (hapus simbol yang sudah dipindah ke `misc/`), `win32/mod.rs`, `runtime/image_loader.rs`, `lib.rs`, `wayland-runner`.

- [ ] **Step 1:** Pindahkan 19 thin modules CEF (selain `dwrite`) ke `misc/desktop_stubs.rs`; `avrt`/`psapi`/`rpcrt4`/`propsys`/`mfplat` + `opengl32` + `dinput8_fallback` + `hid_fallback` + `imm32` + `dbghelp` + `normaliz` + `powrprof` + `wlanapi` + `wldap32` + `userenv` + `wininet` ke `misc/system_stubs.rs` (pecah bila > 900 baris).
- [ ] **Step 2:** Pindahkan `secur32`, `iphlpapi`, `setupapi_base`, `version`, `cfgmgr32`, `winmm` ke file masing-masing di `misc/` dengan 1 resolver kanonik `resolve_<dll>_symbol` per DLL.
- [ ] **Step 3:** Hapus 3 file lama (`media_stubs_wave3b.rs`, `thin_modules_wave4c.rs`, `cef_thin_modules_wave5b.rs`) dan perbarui `image_loader.rs` / `lib.rs` / `wayland-runner`.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 5:** Commit `refactor(linux-host): consolidate thin support DLLs under win32/misc`.

---

### Task 4: Tata `win32/shell/` & `win32/msvcrt/`

**Files:**
- Create: `crates/linux-host/src/win32/shell/{mod,shell32,shlwapi,tests}.rs`
- Create: `crates/linux-host/src/win32/msvcrt/{mod,memory_io,string_math,ucrt,vcruntime,stl_stubs,tests}.rs`
- Delete: `crates/linux-host/src/msvcrt_api.rs`, `crates/linux-host/src/crt_wave5a.rs`
- Modify: `os_builtins_wave3a.rs`, `os_wave5a.rs`, `cef_os_wave5b.rs`, `win32/mod.rs`, `runtime/state.rs`, `runtime/image_loader.rs`, `win64_api.rs`.

- [ ] **Step 1:** Satukan `shell32` & `shlwapi` ke `win32/shell/{mod,shell32,shlwapi,tests}.rs` (1 resolver `resolve_shell32_symbol` & `resolve_shlwapi_symbol`).
- [ ] **Step 2:** Pecah `msvcrt_api.rs` + `crt_wave5a.rs` ke `win32/msvcrt/{mod,memory_io,string_math,ucrt,vcruntime,stl_stubs,tests}.rs` (`<= 950` prod / `<= 1.200` total) dan hapus `msvcrt_api.rs` & `crt_wave5a.rs`.
- [ ] **Step 3:** Perbarui `runtime/state.rs`, `runtime/image_loader.rs`, `win64_api.rs`, dan `win32/mod.rs`.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 5:** Commit `refactor(linux-host): consolidate shell and msvcrt under win32`.

---

### Task 5: Tata `win32/crypt32/` & `win32/ws2_32/`

**Files:**
- Create: `crates/linux-host/src/win32/crypt32/{mod,provider,cert_store,cert_chain,wintrust,bcrypt,tests}.rs`
- Create: `crates/linux-host/src/win32/ws2_32/{mod,socket,reactor,dns,tests}.rs`
- Delete: `crates/linux-host/src/crypto_provider.rs`, `crates/linux-host/src/crypto_wintrust_api.rs`, `crates/linux-host/src/ws2_32_api.rs`
- Modify: `os_builtins_wave3a.rs`, `os_wave5a.rs`, `cef_os_wave5b.rs`, `win32/mod.rs`, `runtime/image_loader.rs`, `lib.rs`, `wayland-runner`.

- [ ] **Step 1:** Satukan `crypto_provider.rs` + `crypto_wintrust_api.rs` + `bcrypt` ke `win32/crypt32/{mod,provider,cert_store,cert_chain,wintrust,bcrypt,tests}.rs` (`<= 950` prod / `<= 1.200` total).
- [ ] **Step 2:** Pecah `ws2_32_api.rs` + ekstra ws2 dari `os_wave5a`/`cef_os_wave5b` ke `win32/ws2_32/{mod,socket,reactor,dns,tests}.rs` (`<= 950` prod / `<= 1.200` total).
- [ ] **Step 3:** Hapus `crypto_provider.rs`, `crypto_wintrust_api.rs`, `ws2_32_api.rs` dan perbarui `lib.rs`, `image_loader.rs`, `wayland-runner`.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 5:** Commit `refactor(linux-host): consolidate crypt32/wintrust/bcrypt and ws2_32 under win32`.

---

### Task 6: Tata `win32/ntdll/` & `win32/advapi32/`

**Files:**
- Create: `crates/linux-host/src/win32/ntdll/{mod,query,rtl,tests}.rs`
- Create: `crates/linux-host/src/win32/advapi32/{mod,registry,security_acl,token,crypto_legacy,scm,stubs,tests}.rs`
- Delete: `crates/linux-host/src/dxvk_support_api.rs`, `crates/linux-host/src/os_builtins_wave3a.rs`, `crates/linux-host/src/token_crypto_wave5c.rs`, `crates/linux-host/src/scm_device_api.rs`, `crates/linux-host/src/os_wave5a.rs`
- Modify: `win64_api.rs`, `cef_os_wave5b.rs`, `win32/mod.rs`, `runtime/image_loader.rs`, `wayland-runner`.

- [ ] **Step 1:** Satukan seluruh simbol `ntdll.dll` ke `win32/ntdll/{mod,query,rtl,tests}.rs`.
- [ ] **Step 2:** Satukan seluruh simbol `advapi32.dll` (registry, ACL/security, token, legacy CryptoAPI, SCM/device, ETW stubs) ke `win32/advapi32/{mod,registry,security_acl,token,crypto_legacy,scm,stubs,tests}.rs`.
- [ ] **Step 3:** Hapus `dxvk_support_api.rs`, `os_builtins_wave3a.rs`, `token_crypto_wave5c.rs`, `scm_device_api.rs`, `os_wave5a.rs`.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 5:** Commit `refactor(linux-host): consolidate ntdll and advapi32 under win32`.

---

### Task 7: Tata `win32/kernel32/` & Hapus Seluruh File Monolitik / `*_wave*` Tersisa

**Files:**
- Create: `crates/linux-host/src/win32/kernel32/{mod,memory,file,path_env,mapping,sync,process,thread,module,tls_fls,time_locale,seh,iocp_timer,pipe_io,console_sysinfo,stubs}.rs` + `tests/{mod,core,file_mapping,iocp_timer,process_sync,compat}.rs` (split dinamis agar tiap file `<= 1.000` prod / `<= 1.200` total)
- Delete: `crates/linux-host/src/win64_api.rs`, `crates/linux-host/src/kernel32_wave3a.rs`, `crates/linux-host/src/kernel32_wave3a_stubs.rs`, `crates/linux-host/src/iocp_threadpool_api.rs`, `crates/linux-host/src/cef_os_wave5b.rs`
- Modify: `crates/linux-host/src/win32/mod.rs` (`register_core_builtins`), `crates/linux-host/src/lib.rs`, `crates/linux-host/src/runtime/{state,image_loader,thread/suspend}.rs`, `crates/linux-host/src/ipc/{handle_passing/mod,named_pipe/{mod,io,reactor,tests}}.rs`.

- [ ] **Step 1:** Pecah dan satukan seluruh implementasi `kernel32.dll` ke `win32/kernel32/` dengan 1 resolver kanonik `resolve_kernel32_symbol`.
- [ ] **Step 2:** Pindahkan registrasi seluruh DLL non-grafis ke `win32::register_core_builtins(...)` dan panggil dari `runtime/image_loader.rs`.
- [ ] **Step 3:** Hapus 5 file lama terakhir (`win64_api.rs`, `kernel32_wave3a.rs`, `kernel32_wave3a_stubs.rs`, `iocp_threadpool_api.rs`, `cef_os_wave5b.rs`).
- [ ] **Step 4:** Perbarui seluruh impor `crate::win64_api` / `crate::kernel32_wave3a` / `crate::iocp_threadpool_api` di `runtime/`, `ipc/`, `lib.rs`, dan `wayland-runner`.
- [ ] **Step 5:** Verifikasi `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] **Step 6:** Commit `refactor(linux-host): consolidate kernel32 under win32 and remove all remaining wave files`.

---

### Task 8: Gerbang Audit & Verifikasi Penuh Fase 3

- [ ] **Step 1:** Audit otomatis Python pada **seluruh** `crates/linux-host/src/**/*.rs`:
  - Akar `crates/linux-host/src/` hanya berisi `['ipc', 'lib.rs', 'platform', 'runtime', 'win32']`.
  - `bad_hdr=0`, `over_prod(>1000)=0`, `over_tot(>1200)=0`, `bad_name=0`, `bad_ident=0` (nol `wave*`/`milestone_*`/`starrail*`/`zfgamebrowser*`), `allows=0`, `unwraps=0`, `bad_dolphin_shadow=0`, `platform_win32_deps=0`.
- [ ] **Step 2:** `cargo test --workspace -- --test-threads=1`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release --workspace`, dan `readelf -d target/release/win64-runner` (100% statis).
- [ ] **Step 3:** Dispatch fresh `pro` whole-branch code reviewer & laporkan hasil akhir.
