# Porting Bersih Gate 2 — Dukungan Wuthering Waves (DX11 & DX12) ke Worktree `.worktrees/wuwa-support` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mem-port secara bersih, minimal, dan 100% patuh `AGENTS.md` seluruh perubahan terverifikasi dari lab Gate 1 (`$LAB`) ke worktree baru `.worktrees/wuwa-support` (`feat/wuwa-support`) dari `main` (`4e04473`) — tanpa file probe, tanpa `.cargo/config.toml` lokal, tanpa pelanggaran clippy/file-cap/Miri — lalu memverifikasi full suite, packaging rilis, zero-regression, dan whole-branch code review sebelum meminta persetujuan merge ke `main`.

**Architecture:** Porting dikelompokkan menjadi 7 task berurutan yang setiap komitnya berdiri sendiri, dapat dikompilasi, lulus unit test, dan lulus `cargo clippy --all-targets -- -D warnings`. Perubahan dipisahkan menurut batas crate & kopling modul (`packaging/profiles` → `portable-executable + windows-runtime` → `linux-host` inti + `executable-runner` → `linux-host` `msvcrt`/UCRT/SEH → `wayland-runner` backend/CLI/OLE → `wayland-runner` GDI32/GDI+/User32/Overlay IPC → Gerbang Verifikasi Akhir & Whole-Branch Review), sekaligus merapikan seluruh temuan audit `AGENTS.md` (`291` error clippy lab, 7 file melampaui batas baris, 3 file probe `14.966` baris, `#[allow]`/`unwrap`/`expect`, dan penamaan spesifik game di `crates/`).

**Tech Stack:** Rust (edition 2024, `#![no_std]` di 4 crate inti, tanpa dependency eksternal baru), PE32+ `.rsrc` parser, Linux x86-64 SUD/seccomp NT syscall trap, `/dev/ntsync`, Wayland multi-thread `wl_display_prepare_read`, Vulkan WSI + DXVK `3.2.1` + vkd3d-proton `3.2` + 10 Kron4ek Wine `10.0` PE DLL (LGPL-2.1 / zlib FAudio), Miri (`nightly`), `cargo clippy -D warnings`.

**Spec:** `docs/superpowers/specs/2026-12-31-wuwa-support-design.md` (disertai artefak validasi Gate 1 di `$LAB/verified_changes.md` dan ketetapan Hybrid Open-Source PE DLL).

## Global Constraints

- **Sumber Gate 1 (READ-ONLY saat porting):** `LAB=/home/budicuy/.gemini/antigravity/brain/8fa41fe6-7b41-400b-910e-018ecabb6ac8/scratch/wuwa_lab`; repo utama `MAIN=/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (`main` @ `4e04473`) **tidak boleh** dimodifikasi langsung — seluruh edit kode hanya di `.worktrees/wuwa-support`.
- **Daftar Pengecualian Mutlak (DILARANG masuk worktree):**
  - `crates/linux-host/src/win32/wuwa_probe.rs` (14.257 baris, 0 referensi)
  - `crates/linux-host/src/win32/shell/shlwapi_probe.rs` (368 baris, 0 referensi)
  - `crates/wayland-runner/src/win32/gdi32/probe_exports.rs` (341 baris, 0 referensi)
  - `$LAB/.cargo/config.toml` (`clang` + `-fuse-ld=mold` khusus lokal agar portabel di semua distro)
  - Seluruh binary sementara (`bin/`), log (`*.log`), screenshot (`*.png`), dump (`*.dmp`), `*.perf`, `*.exe`, `dxvk_backup/`, `dxvk_log/`, `verified_changes.md`, `vk_layer_settings.txt`.
- **Larangan Penghapusan Data Pengguna & Game:**
  - **DILARANG** menghapus atau memodifikasi `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` (prefix login aktif pengguna).
  - **DILARANG** menghapus shader cache GPU (`~/.cache/nvidia/GLCache`, `drive_c/dxvk_cache`).
  - **DILARANG** memodifikasi `/home/budicuy/Game/wuwa/`, `/mnt/SSD_Data/GAME/*`, `dolphin-proton/`, atau `/tmp/hsr_live/user_registry.bin`.
- **Aturan Screenshot:** **DILARANG** mengambil screenshot otomatis kecuali diminta secara eksplisit oleh pengguna; bila diminta, tangkap hanya jendela game (`spectacle -b -n -a`).
- **Kepatuhan Mutlak `AGENTS.md`:**
  - Baris 1 setiap file `.rs`: `// Copyright (c) budicuy by dolphin developer 2026`.
  - Nol `#[allow(...)]`, nol `.unwrap()`/`.expect()` di kode produksi maupun test (`cargo clippy --workspace --all-targets -- -D warnings` = 0 warning).
  - 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap `#![no_std]` tanpa `std`/`libc` pada target non-test.
  - `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test` 0 UB / 0 leak.
  - Batas ukuran file `.rs`: hard cap `<= 1.000` baris produksi non-test dan `<= 1.200` baris total (termasuk `#[cfg(test)]`).
  - Dilarang menaruh nama game (`wuwa`, `wuthering`, `kuro`, `krweb`, `krsdk`) atau kata `dolphin`/`shadow` di luar pengecualian resmi `AGENTS.md` §2/§10 pada `crates/`; nama game hanya boleh di `profiles/wuwa.conf`.
  - Dilarang menyisakan log debug sementara (`OOM-DBG`, `oom_dbg`, `DS_EDIT_DBG`) maupun path lokal `/home/budicuy`, `wayland-1`, `/run/user/1000` di kode runtime.
  - Wajib komentar `// SAFETY:` di atas setiap blok `unsafe` dan compile-time `size_of`/`offset_of!` assert untuk struct ABI `#[repr(C)]`.
  - Dilarang merge atau push ke `main` sebelum seluruh gerbang lulus dan mendapat persetujuan eksplisit pengguna.

## Review Focus

- **Kebocoran artefak lab, simbol probe, atau string path/game lokal ke worktree bersih:** Tidak boleh ada file probe (`wuwa_probe.rs`, `shlwapi_probe.rs`, `probe_exports.rs`), `.cargo/config.toml` lokal, path `/home/budicuy` (termasuk test font `LaguSansBold.otf` yang sebelumnya hardcoded ke `/home/budicuy/Game/wuwa/...`), maupun log sementara `OOM-DBG`/`DS_EDIT_DBG` yang terbawa (dipin di Task 3 & Task 7).
- **Kepatuhan batas file & nol-supresi lint pada pemecahan file besar (`overlay_ipc.rs` 1.651 baris, `bridge.rs` 1.234 baris, `window.rs` 1.062 prod, `sync.rs` 1.070 prod, `os_support.rs` 1.078 prod, `ntdll/mod.rs` 1.013 prod, `kernel32/tests/{ext_io,runtime}.rs` > 1.200, `pointer_constraints.rs:745` `#[allow(clippy::too_many_arguments)]`):** Pemecahan modul wajib mempertahankan seluruh perilaku runtime & ABI persis identik tanpa merusak `overlay_ipc` single-window live Chromium, `DXVK_HUD` 8-bit SRGB filter, maupun `wl_display_prepare_read` MT-safe protocol (dipin di Task 3, Task 5, Task 6, Task 7).
- **Isolasi global state pada `wayland-runner` & determinisme unit test:** Test `gdi32`, `gdiplus`, `ole`, `overlay_ipc`, dan `wayland` tidak boleh memakai `.unwrap()`/`.expect()` dan seluruh 5 crate wajib lulus (serta verifikasi `wayland-runner` bersih dengan `--test-threads=1` maupun tidak menyisakan orphan `/proc/self/exe`) (dipin di Task 5, Task 6, Task 7).
- **Portabilitas lintas GPU (NVIDIA/AMD/Intel), CPU (dengan/tanpa `FSGSBASE`), dan Distro Linux (Arch/Ubuntu/Debian/Fedora/openSUSE):** `MESA_SHADER_CACHE_MAX_SIZE=10G`, `DXVK_SHADER_CACHE_PATH`, fallback font multi-distro di `canvas_font.rs`, dan `AT_HWCAP2` check pada `read_gs_base_fast()` wajib ter-port utuh dan teruji tanpa ketergantungan linker `mold` atau driver NVIDIA (dipin di Task 3, Task 5, Task 6).
- **Kelengkapan bundel Hybrid Open-Source PE DLL & atribusi lisensi LGPL-2.1/zlib:** 10 DLL `wine-runtime` (`vcruntime140*`, `msvcp140*`, `concrt140`, `xaudio2_9`, `comctl32`, `riched20`, `msftedit`) wajib terverifikasi di `versions.env`, `scripts/fetch-graphics-dlls.sh`, `scripts/package-release.sh`, `THIRD_PARTY_NOTICES.md`, dan ikut terkemas di tarball rilis tanpa merusak `debug_info` pada `target/release/dolphin-shadow` (dipin di Task 1 & Task 7).

---

### Task 1: Buat Worktree `.worktrees/wuwa-support` & Port Infrastruktur Packaging, Lisensi, dan Profil `wuwa.conf`

**Files (di `.worktrees/wuwa-support` — branch `feat/wuwa-support` dari `main` `4e04473`):**
- Create worktree: `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/.worktrees/wuwa-support`
- Modify: `versions.env` (tambahkan `WINE_RUNTIME_VERSION=10.0`, `WINE_RUNTIME_URL`, `WINE_RUNTIME_SHA256`)
- Modify: `THIRD_PARTY_NOTICES.md` (tambahkan §3 Wine 10.0 LGPL-2.1 + FAudio zlib + LGPL §6(b) offer)
- Modify: `scripts/fetch-graphics-dlls.sh` (staging 10 DLL `wine-runtime` + verifikasi SHA-256)
- Modify: `scripts/package-release.sh` (validasi & kemas `lib/wine-runtime/*.dll` + `WINE_RUNTIME_VERSION` di file `version`)
- Create: `profiles/wuwa.conf` (`match_exe`, `stub_wintrust`, `compat_builtin_dos_stub`, `elevated_token`, `disabled_exes`, `system32_override_dlls`, `virtual_files`, `default_args = -krqlv=uhd -SkipSplash`, tanpa env Steam)
- Stage untracked build artifacts lokal worktree (di-ignore git): `build/runtime-dlls/{dxvk,vkd3d-proton,wine-runtime}`, `fixtures/dx12-smoke/build`, `tools/steam-shim/build`

**Interfaces:**
- Consumes: `main` (`4e04473`), `$LAB/build/runtime-dlls/` (16 DLL terverifikasi), `$LAB/{versions.env, THIRD_PARTY_NOTICES.md, scripts/fetch-graphics-dlls.sh, scripts/package-release.sh, profiles/wuwa.conf}`.
- Produces: Worktree `.worktrees/wuwa-support` siap bangun, seluruh 16 DLL runtime ter-stage di `build/runtime-dlls/`, skrip packaging & profil `profiles/wuwa.conf` tervalidasi.

- [ ] **Step 1: Buat worktree `.worktrees/wuwa-support` dari `main` (`4e04473`) dan stage artefak `build/`**

Run:
```bash
MAIN=/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow
LAB=/home/budicuy/.gemini/antigravity/brain/8fa41fe6-7b41-400b-910e-018ecabb6ac8/scratch/wuwa_lab
WT="$MAIN/.worktrees/wuwa-support"
git -C "$MAIN" worktree add "$WT" -b feat/wuwa-support main && \
mkdir -p "$WT/build" "$WT/fixtures/dx12-smoke" "$WT/tools/steam-shim" && \
cp -r "$LAB/build/runtime-dlls" "$WT/build/" && \
cp -r "$MAIN/fixtures/dx12-smoke/build" "$WT/fixtures/dx12-smoke/" && \
cp -r "$MAIN/tools/steam-shim/build" "$WT/tools/steam-shim/" && \
test ! -e "$WT/.cargo/config.toml" && \
ls -1 "$WT/build/runtime-dlls/wine-runtime" | wc -l
```
Expected: worktree terbuat di `4e04473`, tidak ada `.cargo/config.toml`, dan `build/runtime-dlls/wine-runtime` berisi tepat `10` berkas DLL.

- [ ] **Step 2: Port `versions.env`, `THIRD_PARTY_NOTICES.md`, `scripts/*.sh`, dan `profiles/wuwa.conf`**

Salin ke `$WT` dari `$LAB`:
- `versions.env`
- `THIRD_PARTY_NOTICES.md`
- `scripts/fetch-graphics-dlls.sh`
- `scripts/package-release.sh`
- `profiles/wuwa.conf`

- [ ] **Step 3: Verifikasi sintaks skrip, kelengkapan 16 DLL, dan isi `profiles/wuwa.conf`**

Run:
```bash
cd "$WT" && \
bash -n scripts/fetch-graphics-dlls.sh scripts/package-release.sh && \
! grep -qi "steam" profiles/wuwa.conf && \
grep -q "default_args = -krqlv=uhd -SkipSplash" profiles/wuwa.conf && \
grep -q "WINE_RUNTIME_VERSION=10.0" versions.env && \
grep -q "FAudio" THIRD_PARTY_NOTICES.md && \
git status -sb
```
Expected: semua cek keluar 0; `git status -sb` hanya menampilkan 5 file di atas.

- [ ] **Step 4: Commit Task 1**

```bash
cd "$WT" && \
git add versions.env THIRD_PARTY_NOTICES.md scripts/fetch-graphics-dlls.sh scripts/package-release.sh profiles/wuwa.conf && \
git commit -m "build(runtime-dlls,profiles): add Wine 10.0 runtime DLL bundling, notices, and Wuthering Waves profile"
```

---

### Task 2: Port Crate Murni `#![no_std]` (`portable-executable` & `windows-runtime`) + Gerbang Miri

**Files (di `.worktrees/wuwa-support`):**
- Create: `crates/portable-executable/src/resource.rs` (319 baris — parser PE `.rsrc` 3-tingkat `#![no_std]`)
- Modify: `crates/portable-executable/src/{header.rs, lib.rs}` (`RESOURCE_DIRECTORY_INDEX = 2` & ekspor `resource`)
- Modify: `crates/windows-runtime/src/core/compat_config.rs` (`disabled_exes`, `system32_override_dlls`, `virtual_files`, `elevated_token`, `path_matches_virtual_suffix`)
- Modify: `crates/windows-runtime/src/core/virtual_memory.rs` (`O(log N)` zero-clone `VirtualMemoryTracker`)
- Modify: `crates/windows-runtime/src/core/{handle_table.rs, pe_synth.rs}`
- Modify: `crates/windows-runtime/src/input/window_types/registry.rs`
- Modify: `crates/windows-runtime/src/symbols/aliases.rs`

**Interfaces:**
- Consumes: `portable_executable::{DataDirectory, PortableExecutableError, RelativeVirtualAddress}`, `smallvec::SmallVec`.
- Produces:
  - `portable_executable::RESOURCE_DIRECTORY_INDEX: usize`
  - `portable_executable::resource::{ImageResourceDirectory, ImageResourceDirectoryEntry, ImageResourceDataEntry, ResourceId, ResourceDataLocation, find_resource_in_mapped_image, parse_int_or_hash_resource_id}`
  - `windows_runtime::core::compat_config::{CompatOptions, path_matches_virtual_suffix}`
  - `windows_runtime::core::virtual_memory::VirtualMemoryTracker` (`O(log N)` query/reserve/commit/release)

- [ ] **Step 1: Port 9 file terverifikasi di `portable-executable` & `windows-runtime` dari `$LAB`**

Salin tepat 9 file yang terdaftar pada blok `Files` di atas dari `$LAB` ke `$WT`.

- [ ] **Step 2: Verifikasi kepatuhan `AGENTS.md`, unit test, clippy, dan Miri**

Run:
```bash
cd "$WT" && \
cargo clippy -p portable-executable -p windows-runtime --all-targets -- -D warnings && \
cargo test -p portable-executable -p windows-runtime && \
cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: clippy 0 warning, `portable-executable` (`22+ passed; 0 failed`), `windows-runtime` (`111+ passed; 0 failed`), Miri 0 UB / 0 leak (bila test tertentu di `windows-runtime` membutuhkan `-Zmiri-ignore-leaks` hanya untuk static test fixture, audit terlebih dahulu agar nol kebocoran nyata!).

- [ ] **Step 3: Commit Task 2**

```bash
cd "$WT" && \
git add crates/portable-executable/ crates/windows-runtime/ && \
git commit -m "feat(pe,windows-runtime): add no_std PE .rsrc parser, O(log N) VM tracker, and generic compat options"
```

---

### Task 3: Port `linux-host` Inti (Platform, Runtime, IPC, NT/Kernel32/Advapi32/Driver/WS2_32/DWrite/Shell/Misc) + `executable-runner` (Nol Probe, File-Cap & Clippy Bersih)

**Files (di `.worktrees/wuwa-support`):**
- **EXCLUDE secara mutlak:** `crates/linux-host/src/win32/wuwa_probe.rs`, `crates/linux-host/src/win32/shell/shlwapi_probe.rs`.
- **Port bersih (tanpa `win32/msvcrt/` dulu — `msvcrt/` di-port di Task 4):**
  - `crates/linux-host/src/lib.rs`
  - `crates/linux-host/src/platform/{crash_handler.rs, filesystem.rs, nt_syscall_trap.rs, ntsync_device.rs, prefix_materializer.rs, syscall/*}`
  - `crates/linux-host/src/runtime/{state.rs, process_heap.rs, image_loader.rs, module_loader/*, thread/*}`
  - `crates/linux-host/src/ipc/{mod.rs, driver_ipc.rs, shared_sync.rs, namespace.rs, named_pipe/reactor.rs}`
  - `crates/linux-host/src/win32/{mod.rs, handles.rs, ole_tls.rs, export_tables.rs}` (di `export_tables.rs`, entri `msvcrt` baru disiapkan di Task 4 agar Task 3 langsung compile bersih)
  - `crates/linux-host/src/win32/{ntdll/*, kernel32/*, advapi32/*, ntoskrnl/*, ws2_32/*, dwrite/*, shell/* (kecuali shlwapi_probe.rs), misc/*}`
  - `crates/executable-runner/src/{cli.rs, main.rs}` & `crates/executable-runner/tests/e2e_process_ipc_net.rs`
- **Pembersihan Wajib `AGENTS.md` yang dikerjakan langsung saat port:**
  1. **Pecah file melampaui batas (`<= 1.000` prod / `<= 1.200` total):**
     - `crates/linux-host/src/win32/kernel32/sync.rs` (1.070 prod) → pisah helper driver/wait ke sibling submodul (mis. `kernel32/sync_wait.rs`) sehingga keduanya `<= 850` baris.
     - `crates/linux-host/src/win32/kernel32/tests/ext_io.rs` (1.275 baris) → pisah test mapping/semaphore ke `kernel32/tests/ext_mapping.rs` sehingga keduanya `<= 800` baris; ganti 3 `.expect()` dengan `let ... else { panic!(...) }`; ganti nama `DolphinShadowSemTest` → `RuntimeSemTest` (`AGENTS.md` §2).
     - `crates/linux-host/src/win32/kernel32/tests/runtime.rs` (1.414 baris) → pisah ke `kernel32/tests/runtime.rs` + `kernel32/tests/runtime_compat.rs` sehingga keduanya `<= 800` baris.
     - `crates/linux-host/src/win32/misc/os_support.rs` (1.078 prod) → pindahkan ekspor tambahan ke `misc/aux_dlls.rs` / `misc/os_support_dbghelp.rs` sehingga `os_support.rs <= 900` prod.
     - `crates/linux-host/src/win32/ntdll/mod.rs` (1.013 prod) → pindahkan helper ke `ntdll/compat_exports.rs` sehingga `ntdll/mod.rs <= 950` prod.
     - `crates/linux-host/src/win32/ws2_32/tests.rs` (1.076 baris) → pecah test `mswsock`/reactor ke `ws2_32/tests_ext.rs` sehingga keduanya `<= 700` baris.
  2. **Hapus hardcoded path lokal & `.expect()` pada `dwrite/truetype/tests.rs:193,216`:**
     - Ganti test yang membaca `/home/budicuy/Game/wuwa/.../LaguSansBold.otf` dengan fixture SFNT/CFF sintetis (in-memory) yang menguji parser `cff.rs` tanpa bergantung pada file game di disk lokal, dan ganti `.expect(...)` dengan `let ... else { panic!(...) }`.
  3. **Selesaikan seluruh error clippy di bagian non-msvcrt (~85 error):**
     - Tambahkan komentar `// SAFETY:` di atas setiap blok `unsafe` di `misc/system_stubs.rs`, `ntoskrnl/{instr_emu,wdm_ps_mm,wdm_core}.rs`, `kernel32/{memory,compat,resources,ext_path,seh,seh_hw,stubs_actctx,timer_wait,sync}.rs`, `ws2_32/mod.rs`, `platform/crash_handler.rs`, `dwrite/truetype/cff.rs`, `runtime/{image_loader,thread/context}.rs`, `ole_tls.rs`, `shell/{shlwapi_path_reg,shell32}.rs`.
     - Perbaiki lint non-safety (`not_unsafe_ptr_arg_deref`, `manual_c_str_literals`, `collapsible_if`/`collapsible_match`, `manual_range_contains`, `manual_is_multiple_of`, `declare_interior_mutable_const`, `type_complexity`, `manual_div_ceil`/`checked_div`, `let_and_return`, `useless_conversion`).

**Interfaces:**
- Consumes: `portable_executable::resource::*`, `windows_runtime::core::{compat_config::*, virtual_memory::*}`.
- Produces:
  - `linux_host::runtime::state::trace_hot_call` (single `Relaxed` atomic fast-path)
  - `linux_host::runtime::process_heap::ProcessHeapPool` (`RangeIndex` + 2MiB/4MiB slabs)
  - `linux_host::win32::ntdll::virtual_mem::{ntdll_zw_allocate_virtual_memory, ntdll_zw_free_virtual_memory, ntdll_zw_allocate_virtual_memory_ex}`
  - `linux_host::win32::kernel32::{resources::*, lookup_env_value, seh::win64_rtl_unwind_ex}`
  - `linux_host::win32::{ntoskrnl::*, ws2_32::mswsock::*, dwrite::truetype::cff::*, shell::shlwapi_path_reg::*, ole_tls::*}`
  - `linux_host::ipc::{driver_ipc::*, shared_sync::*}`

- [ ] **Step 1: Port seluruh file `linux-host` (non-`msvcrt`) dan `executable-runner` dari `$LAB`, mengecualikan 2 file probe**

Pastikan tidak ada `wuwa_probe.rs` maupun `shlwapi_probe.rs` di `$WT/crates/linux-host/`.

- [ ] **Step 2: Terapkan pemecahan file > 1.000/1.200 baris, hapus path lokal `dwrite/truetype/tests.rs`, dan perbaiki seluruh lint clippy & `// SAFETY:`**

Jalankan cek ukuran file & clippy hingga bersih 0 error.

- [ ] **Step 3: Verifikasi GREEN, clippy 0 warning, dan file-cap check**

Run:
```bash
cd "$WT" && \
cargo clippy -p linux-host -p executable-runner --all-targets -- -D warnings && \
cargo test -p linux-host -p executable-runner && \
test ! -e crates/linux-host/src/win32/wuwa_probe.rs && \
test ! -e crates/linux-host/src/win32/shell/shlwapi_probe.rs
```
Expected: clippy 0 warning, seluruh unit test `linux-host` & E2E `executable-runner` PASS.

- [ ] **Step 4: Commit Task 3**

```bash
cd "$WT" && \
git add crates/linux-host/ crates/executable-runner/ && \
git commit -m "feat(linux-host,executable-runner): port verified runtime, NT VM, PE .rsrc, driver IPC, and hot-path optimizations"
```

---

### Task 4: Port `linux-host` UCRT/MSVC/SEH (`crates/linux-host/src/win32/msvcrt/`) & Forwarder Tabel Ekspor

**Files (di `.worktrees/wuwa-support`):**
- Create: `crates/linux-host/src/win32/msvcrt/{ucrt_eh_rtti.rs, ucrt_ext.rs, ucrt_ext_io.rs, ucrt_sdk_ext.rs, ucrt_sdk_scanf.rs, ucrt_startup_math.rs, ucrt_wine_compat.rs, ucrt_wine_math.rs}`
- Modify: `crates/linux-host/src/win32/msvcrt/{mod.rs, memory_io.rs, string_math.rs, ucrt.rs, vcruntime.rs, tests.rs}`
- Modify: `crates/linux-host/src/win32/export_tables.rs` (aktifkan seluruh ekspor UCRT/MSVCRT terverifikasi, pastikan `<= 1.000` prod baris — bila perlu pecah konstanta ekspor ke submodul `export_tables_crt.rs`)

**Interfaces:**
- Consumes: `linux_host::win32::kernel32::{lookup_env_value, seh::win64_rtl_unwind_ex, active_heap_*}`.
- Produces:
  - SEH x64 `__C_specific_handler` (`vcruntime.rs`) penuh (`SCOPE_TABLE` `__except`/`__finally` + `RtlUnwindEx`)
  - 43 target forwarder Wine 10.0 `vcruntime140`/`msvcp140` (`ucrt_eh_rtti.rs`) + fungsi math/scanf/stdio/getenv/EOF/ERR/clearerr/ungetc/fseek UCRT (`ucrt_*.rs`, `string_math.rs`, `memory_io.rs`).

- [ ] **Step 1: Port seluruh modul `crates/linux-host/src/win32/msvcrt/` dan wiring `export_tables.rs` dari `$LAB`**

- [ ] **Step 2: Bersihkan seluruh pelanggaran `AGENTS.md` pada `msvcrt/` (~205 error clippy)**

1. Tambahkan komentar `// SAFETY:` spesifik di atas setiap blok `unsafe` pada `ucrt_sdk_ext.rs` (~69), `ucrt_ext_io.rs` (~44), `ucrt_startup_math.rs` (~37), `ucrt_sdk_scanf.rs` (~32), `ucrt_ext.rs` (~23), serta `ucrt_eh_rtti.rs`/`ucrt_wine_*.rs`/`memory_io.rs`/`vcruntime.rs`.
2. Hapus penyebutan nama game pada komentar `crates/linux-host/src/win32/msvcrt/ucrt_sdk_ext.rs:2` (ganti daftar nama DLL spesifik game dengan deskripsi generik `"DLL SDK native pihak ketiga (curl, sqlite3, MFC, dll.)"`).
3. Ganti 5 `.expect(...)` di `crates/linux-host/src/win32/msvcrt/tests.rs:809,818,821,830,862` menjadi `let ... else { panic!(...) }`, dan rapikan komentar `tests.rs:657` (`shadowed` → `masked`) agar audit §2 bersih 0 temuan.
4. Pastikan `export_tables.rs` dan setiap file `msvcrt/*.rs` berada `<= 1.000` prod / `<= 1.200` total baris.

- [ ] **Step 3: Verifikasi GREEN & clippy 0 warning pada seluruh `linux-host`**

Run:
```bash
cd "$WT" && \
cargo clippy -p linux-host --all-targets -- -D warnings && \
cargo test -p linux-host
```
Expected: clippy 0 warning, `linux-host` `296+ passed; 0 failed`.

- [ ] **Step 4: Commit Task 4**

```bash
cd "$WT" && \
git add crates/linux-host/src/win32/msvcrt/ crates/linux-host/src/win32/export_tables.rs && \
git commit -m "feat(linux-host/msvcrt): port UCRT forwarders, C99 stdio/math/getenv, and x64 __C_specific_handler"
```

---

### Task 5: Port `wayland-runner` Backend (Vulkan WSI, Wayland MT-Safe Pump), CLI/Profile/Sync/Cache Portabel, & OLE/WASAPI/Input/WinHTTP

**Files (di `.worktrees/wuwa-support`):**
- Modify: `crates/wayland-runner/src/backend/vulkan/bridge.rs` (filter format surface `VK_COLOR_SPACE_SRGB_NONLINEAR_KHR` ke 8-bit `R8G8B8A8`/`B8G8B8A8` untuk `DXVK_HUD` sambil mempertahankan HDR10) — **pisah unit test ke `backend/vulkan/tests.rs` agar `bridge.rs <= 950` baris total!**
- Modify: `crates/wayland-runner/src/backend/wayland/{mod.rs, scale.rs, pointer_constraints.rs, tests.rs}` & Create `shm_subsurface.rs` — **hapus `#[allow(clippy::too_many_arguments)]` di `pointer_constraints.rs:745` dengan mengelompokkan fungsi FFI ke struct `WaylandDisplayDispatchFns`!**
- Modify: `crates/wayland-runner/src/{main.rs, cli.rs, profile.rs, graphics_sync.rs, doctor.rs}` (`MESA_SHADER_CACHE_MAX_SIZE=10G`, `DXVK_SHADER_CACHE_PATH`, sync 10 DLL `wine-runtime`, flag `--disable-exe=`/`--system32-override=`/`--virtual-file=`/`--elevated-token`, `cli.rs <= 1.150` baris total).
- Create/Modify: `crates/wayland-runner/src/win32/ole/{mod.rs, hglobal_stream.rs, wasapi_services.rs, audio_render.rs, oleaut32.rs, wasapi.rs, tests.rs}` — **ganti 2 `.expect()` di `ole/tests.rs:554,607` dengan `let ... else { panic!(...) }`.**
- Modify: `crates/wayland-runner/src/win32/input_api/setupapi_hid/{mod.rs, tests.rs}` & `crates/wayland-runner/src/win32/winhttp/session.rs` (serta file backend audio/process lain yang berubah di `$LAB` selain `gdi32`/`gdiplus`/`user32`).

**Interfaces:**
- Consumes: `windows_runtime::core::compat_config::CompatOptions`, `linux_host::*`.
- Produces:
  - `WaylandConnection::pump_events` menggunakan protokol MT-safe `wl_display_prepare_read` (`pump_display_step` dengan struct `WaylandDisplayDispatchFns`, nol `#[allow]`)
  - `vulkan/bridge.rs` filter format 8-bit SRGB non-linear untuk `DXVK_HUD`
  - `graphics_sync.rs` sinkronisasi 16 DLL (`dxvk` + `vkd3d-proton` + `wine-runtime`)
  - `main.rs` konfigurasi shader cache lintas vendor (`__GL_SHADER_DISK_CACHE*` + `MESA_SHADER_CACHE_MAX_SIZE=10G` + `DXVK_SHADER_CACHE_PATH`)
  - `win32/ole` (`hglobal_stream`, `wasapi_services`, 45 ekspor `oleaut32` dengan `#10` `oa_stub_10` tetap terjaga).

- [ ] **Step 1: Port file backend, CLI/profile/sync, OLE, input_api, dan winhttp dari `$LAB` (kecuali `gdi32`/`gdiplus`/`user32`)**

- [ ] **Step 2: Terapkan cleanup wajib `AGENTS.md` (pecah `bridge.rs`, hapus `#[allow]` di `pointer_constraints.rs`, ganti `.expect()` di `ole/tests.rs`, lengkapi `// SAFETY:` & clippy)**

- [ ] **Step 3: Verifikasi GREEN, clippy 0 warning, dan file-cap check**

Run:
```bash
cd "$WT" && \
cargo clippy -p wayland-runner --all-targets -- -D warnings && \
cargo test -p wayland-runner -- --test-threads=1 && \
wc -l crates/wayland-runner/src/backend/vulkan/bridge.rs crates/wayland-runner/src/cli.rs
```
Expected: clippy 0 warning, seluruh test `wayland-runner` PASS (termasuk `wayland_pump_display_step_follows_mt_safe_prepare_read_protocol`), `bridge.rs <= 1.000`, `cli.rs <= 1.150`, dan `grep -rn '#\!?\[allow(' crates/wayland-runner/src/` = kosong.

- [ ] **Step 4: Commit Task 5**

```bash
cd "$WT" && \
git add crates/wayland-runner/ && \
git commit -m "feat(wayland-runner): port MT-safe Wayland pump, Vulkan HUD format filter, wine-runtime sync, and OLE/WASAPI"
```

---

### Task 6: Port `wayland-runner` GDI32/Uniscribe, GDI+, & User32 (Single-Window Overlay IPC, Font Multi-Distro, `ScriptStringOut` Fix)

**Files (di `.worktrees/wuwa-support`):**
- **EXCLUDE secara mutlak:** `crates/wayland-runner/src/win32/gdi32/probe_exports.rs` (341 baris).
- Create/Modify: `crates/wayland-runner/src/win32/mod.rs` (daftarkan builtin `gdiplus.dll`)
- Create/Modify: `crates/wayland-runner/src/win32/gdi32/{mod.rs, canvas.rs, canvas_font.rs, canvas_ops.rs, compat_ext.rs, uniscribe.rs, stubs.rs, tests.rs}` (termasuk fallback font Arch/Ubuntu/Debian/Fedora/openSUSE di `canvas_font.rs`, `ScriptStringAnalysis.hdc` fix + `gdi_script_string_out_draws_to_analysed_dc_pixels` di `compat_ext.rs`/`tests.rs`, tabel GDI Region + `PtInRegion`)
- Create: `crates/wayland-runner/src/win32/gdiplus/{mod.rs, draw.rs}`
- Create/Modify: `crates/wayland-runner/src/win32/user32/{mod.rs, abi.rs, clipboard_timer.rs, compat_ext.rs, controls.rs, cursor_sync.rs, dialog.rs, dispatch.rs, display_spi.rs, input_cursor.rs, message_pump.rs, scroll.rs, state.rs, stubs.rs, wayland_pump.rs, window.rs, window_ipc.rs, tests/window_msg.rs}`
- Create (pecahan bersih dari `overlay_ipc.rs` 1.651 baris): `crates/wayland-runner/src/win32/user32/overlay_ipc/{mod.rs, shm.rs, events.rs, tests.rs}` (setiap file `<= 650` baris!)

**Interfaces:**
- Consumes: `wayland_runner::backend::wayland::shm_subsurface`, `wayland_runner::win32::gdi32::canvas`, `wayland_runner::win32::user32::state` (`try_lock()` pada `pump_wayland_events()`).
- Produces:
  - Single-window live Chromium overlay composite (`overlay_ipc/{mod,shm,events}.rs`), `WM_CLOSE`/`WM_SYSCOMMAND(SC_CLOSE)`, `should_skip_eager_toplevel`
  - `gdi32::compat_ext::gdi_script_string_{analyse,out,free}` dengan `hdc` tersimpan per analisis
  - `gdi32::canvas_font` fallback lintas distro Linux (Arch/Ubuntu/Debian/Fedora/openSUSE)
  - `gdiplus.dll` flat API clean-room (`resolve_gdiplus_symbol`).

- [ ] **Step 1: Port `gdi32` (tanpa `probe_exports.rs`), `gdiplus`, dan `user32` dari `$LAB`**

- [ ] **Step 2: Terapkan pemecahan file & cleanup wajib `AGENTS.md`**

1. **Pecah `overlay_ipc.rs` (1.651 baris) → `user32/overlay_ipc/{mod.rs, shm.rs, events.rs, tests.rs}`** (semua `<= 650` baris); ganti seluruh 12 `.expect(...)` di `tests.rs` menjadi `let ... else { panic!(...) }`; ubah komentar `overlay_ipc` baris 259 (`KRWebClient.exe` → `proses publisher overlay eksternal`).
2. **Pecah `user32/window.rs` (1.062 prod baris)** → pindahkan helper properti/class/positioning ke sibling module (mis. `user32/window_props.rs`) sehingga `window.rs <= 900` prod baris.
3. **Hapus 8 `.unwrap()` di `gdiplus/mod.rs:829..890`** (ganti dengan `let ... else { panic!(...) }` di unit test).
4. **Hapus 7 `.expect()` di `gdi32/tests.rs:422..563`** (ganti dengan `let ... else { panic!(...) }`).
5. Rapikan komentar non-kode di `user32/controls.rs:899` (`COLOR_BTNSHADOW` adalah konstanta Win32 resmi — tetap sah) dan `user32/dispatch.rs:269` (`shadow space` → `home space` bila diinginkan agar audit teks 100% bersih), serta selesaikan seluruh `// SAFETY:` & lint clippy di `gdi32`, `gdiplus`, dan `user32`.

- [ ] **Step 3: Verifikasi GREEN, clippy 0 warning, dan file-cap check**

Run:
```bash
cd "$WT" && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p wayland-runner -- --test-threads=1 && \
test ! -e crates/wayland-runner/src/win32/gdi32/probe_exports.rs
```
Expected: clippy 0 warning di seluruh workspace, `wayland-runner` `198+ passed; 0 failed` (termasuk `gdi_script_string_out_draws_to_analysed_dc_pixels` dan `overlay_ipc` tests).

- [ ] **Step 4: Commit Task 6**

```bash
cd "$WT" && \
git add crates/wayland-runner/ && \
git commit -m "feat(wayland-runner/ui): port GDI32 canvas/Uniscribe, GDI+, multi-distro fonts, and modular single-window overlay IPC"
```

---

### Task 7: Gerbang Verifikasi Menyeluruh, Audit `AGENTS.md`, Packaging Rilis, Zero-Regression, & Whole-Branch Code Review

**Files:**
- Verify only di `.worktrees/wuwa-support` (perbaikan TDD hanya jika ada temuan dari audit atau reviewer).

**Interfaces:**
- Consumes: Branch `feat/wuwa-support` lengkap di `.worktrees/wuwa-support`, `scripts/package-release.sh`, `/home/budicuy/Game/wuwa` (READ-ONLY), `/mnt/SSD_Data/GAME/{ZZZ,HSR}` (READ-ONLY).
- Produces:
  - Bukti segar 0 error clippy, 5-crate test suite PASS, Miri PASS, audit otomatis `AGENTS.md` 0 pelanggaran.
  - Tarball rilis `dist/dolphin-shadow-*-linux-x86_64.tar.zst` + checksum `.sha256` valid, berisi `profiles/wuwa.conf` + 16 DLL (`dxvk`, `vkd3d-proton`, `wine-runtime`), dengan `debug_info` utuh pada `target/release/dolphin-shadow`.
  - Laporan hasil zero-regression (`doctor`, `dx12_smoke.exe`, `PROFILE=zzz`, `PROFILE=hsr`) & smoke test worktree binary.
  - Laporan review independen `requesting-code-review` (whole-branch `main..HEAD`) siap diajukan ke pengguna untuk persetujuan merge ke `main` & penghapusan `$LAB`.

- [ ] **Step 1: Jalankan Audit Otomatis `AGENTS.md` pada seluruh `crates/` yang berubah**

Run:
```bash
cd "$WT" && python3 - <<'PY'
import re, subprocess
from pathlib import Path

COPYRIGHT = "// Copyright (c) budicuy by dolphin developer 2026"
changed = subprocess.check_output(["git", "diff", "--name-only", "main..HEAD"], text=True).splitlines()
fails = []
for rel in changed:
    if not rel.startswith("crates/") or not rel.endswith(".rs"):
        continue
    p = Path(rel)
    if not p.exists():
        continue
    text = p.read_text()
    lines = text.splitlines()
    if not lines or lines[0] != COPYRIGHT:
        fails.append(f"{rel}: missing copyright header")
    test_line = next((i for i, l in enumerate(lines, 1) if l.strip().startswith("#[cfg(test)]")), None)
    prod = (test_line - 1) if test_line else len(lines)
    if prod > 1000:
        fails.append(f"{rel}: prod lines {prod} > 1000")
    if len(lines) > 1200:
        fails.append(f"{rel}: total lines {len(lines)} > 1200")
    if re.search(r'#!?\[allow\(', text):
        fails.append(f"{rel}: forbidden #[allow(...)]")
    if re.search(r'\.(unwrap|expect)\s*\(', text):
        fails.append(f"{rel}: forbidden .unwrap()/.expect()")
    if re.search(r'\b(wuwa|wuthering|kuro|krsdk|krweb|OOM-DBG|oom_dbg|DS_EDIT_DBG)\b', text, re.I):
        fails.append(f"{rel}: forbidden game/debug token")
    if "tests/" not in rel and re.search(r'/home/budicuy|wayland-1|/run/user/1000', text):
        fails.append(f"{rel}: hardcoded local path/env")
    if "probe" in rel:
        fails.append(f"{rel}: probe file leaked")
if fails:
    print("AUDIT FAILED:")
    for f in fails:
        print("  -", f)
    raise SystemExit(1)
print(f"AGENTS.md AUDIT PASS across {len(changed)} changed files!")
PY
```
Expected: `AGENTS.md AUDIT PASS across ... changed files!` (exit 0).

- [ ] **Step 2: Jalankan Full Clippy, 5-Crate Test Suite, dan Full Miri**

Run:
```bash
cd "$WT" && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p portable-executable -p windows-runtime -p linux-host -p executable-runner && \
cargo test -p wayland-runner -- --test-threads=1 && \
cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: clippy 0 warning, seluruh test 5 crate PASS, Miri 0 UB / 0 leak.

- [ ] **Step 3: Bangun Tarball Rilis (`--no-fetch`) & Verifikasi Isi + `debug_info`**

Run:
```bash
cd "$WT" && \
bash scripts/package-release.sh --no-fetch && \
(cd dist && sha256sum -c *.sha256) && \
file target/release/dolphin-shadow | grep -q "with debug_info" && \
tar --zstd -tf dist/*.tar.zst | grep -E "profiles/wuwa\.conf|lib/wine-runtime/" | sort
```
Expected: checksum OK, `debug_info` utuh, tarball memuat `profiles/wuwa.conf` dan seluruh 10 DLL `lib/wine-runtime/*.dll`.

- [ ] **Step 4: Verifikasi Zero-Regression (`doctor`, `dx12_smoke.exe`, ZZZ, HSR) & Smoke Test Binary Worktree**

1. Ekstrak tarball ke `/tmp/verify_wuwa_wt/` (tanpa menyentuh `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa`, shader cache, maupun `/tmp/hsr_live/user_registry.bin`).
2. Jalankan `dolphin-shadow doctor` → exit `0`.
3. Jalankan `dx12_smoke.exe` → `PASS: dx12-smoke-present`.
4. Jalankan smoke test zero-regression `PROFILE=zzz` & `PROFILE=hsr` (bila direktori game tersedia di `/mnt/SSD_Data/GAME/`), cek `CRASH=0` & `MISS=0`, dan verifikasi SHA-256 `/tmp/hsr_live/user_registry.bin` tetap utuh (`3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`) bila ada.
5. Bersihkan direktori sementara `/tmp/verify_wuwa_wt/` serta pastikan 0 proses orphan (`dolphin-shadow`/`exe`).
6. *(Opsional hanya bila pengguna meminta uji live WuWa dari binary worktree: jalankan DX11 dengan `DXVK_HUD` / DX12 — **jangan** ambil screenshot kecuali diminta eksplisit oleh pengguna.)*

- [ ] **Step 5: Dispatch Whole-Branch Code Review (`superpowers:requesting-code-review`)**

Jalankan reviewer subagent konteks segar atas seluruh diff `main..HEAD` di `.worktrees/wuwa-support`, selesaikan semua temuan Critical/Important (dengan re-verifikasi clippy + test + Miri), lalu laporkan ringkasan hasil ke pengguna dan **minta persetujuan eksplisit** sebelum merge ke `main` dan menghapus `$LAB`.
