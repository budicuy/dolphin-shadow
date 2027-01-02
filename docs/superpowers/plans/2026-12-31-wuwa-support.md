# Dukungan Wuthering Waves (DX11 & DX12 hingga 3D World, Satu Fase Terpadu) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menghadirkan dukungan Wuthering Waves (DX11 & DX12, melalui `Wuthering Waves.exe` maupun `Client-Win64-Shipping.exe`, dengan `-krqlv=uhd -SkipSplash`) sampai tampil halaman login dan tembus 3D world melalui validasi bersih terlebih dahulu di `/tmp/wuwa_lab/` lalu port minimal berbasis TDD ke worktree baru `.worktrees/wuwa-support`.

**Architecture:** Pekerjaan dibagi menjadi 2 gerbang berurutan dalam satu fase: **Gerbang 1 (Task 1–2)** menyalin `main` ke `/tmp/wuwa_lab/` (di luar git, belum membuat worktree), memasang fondasi kontrak Wine (direct NT VM syscalls `0x18`/`0x1E`/`0x6B`, parser PE `.rsrc`, simbol CoreCLR/bootstrapper, dan ekstensi profil generik), lalu mendiagnosis & membuktikan seluruh celah runtime hingga layar login & 3D world DX11/DX12 terverifikasi screenshot. **Gerbang 2 (Task 3–6)** baru membuat worktree bersih `.worktrees/wuwa-support` dan mengimplementasikan ulang **hanya** perubahan minimal tervalidasi secara TDD ketat (nol kode eksperimen/legacy, nol pembengkakan binary), lulus clippy/Miri/full suite/zero-regression.

**Tech Stack:** Rust (edition 2024, `#![no_std]` di 4 crate inti, nol dependency eksternal baru), PE32+ `.rsrc` parser, Linux x86-64 SUD/seccomp NT syscall trap, DXVK `v3.2.1` + vkd3d-proton `v3.2`, referensi READ-ONLY Wine (`wine-cachyos`), `dwproton-11.0-20`, dan `dolphin-proton`.

**Spec:** `docs/superpowers/specs/2026-12-31-wuwa-support-design.md`

## Global Constraints

- **Wajib lab `/tmp/wuwa_lab/` dulu sebelum membuat worktree:** Dilarang membuat `.worktrees/wuwa-support` atau mengedit repo utama/worktree sebelum Task 2 menghasilkan bukti **screenshot nyata** (`read_file`) tampilan halaman login (dan 3D world) Wuthering Waves yang valid di `/tmp/wuwa_lab/` serta daftar minimal perubahan `/tmp/wuwa_lab/verified_changes.md`.
- **Tiga Referensi Utama (WAJIB READ-ONLY, dilarang diubah):**
  1. Source Wine: `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/build/src/wine-cachyos/`
  2. dwproton: `/home/budicuy/.local/share/nadare/runners/dwproton-11.0-20-x86_64/`
  3. dolphin-proton: `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/` & `/home/budicuy/.local/share/dolphin-launcher/runners/Dolphin-Proton/current/`
- Dilarang memodifikasi `/home/budicuy/Game/wuwa/`, `/mnt/SSD_Data/GAME/*`, atau `/tmp/hsr_live/user_registry.bin` (SHA-256 `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`).
- Baris 1 setiap file `.rs` wajib persis: `// Copyright (c) budicuy by dolphin developer 2026`.
- Nol `#[allow(...)]`, nol `.unwrap()`/`.expect()` di kode produksi maupun test (`cargo clippy --workspace --all-targets -- -D warnings` wajib 0 warning).
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib tetap `#![no_std]`; `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test` 0 UB / 0 leak.
- Dilarang menaruh nama game (`wuwa`, `wuthering`, `kuro`, `ace`) di dalam `crates/`; hanya boleh di file profil eksternal `profiles/wuwa.conf`.
- Batas ukuran file `.rs`: soft `<= 600`, hard cap `<= 1.000` prod / `<= 1.200` total (`ntdll/mod.rs` saat ini 1.196 baris → kode NT VM baru wajib di submodul `ntdll/virtual_mem.rs`; `cli.rs` saat ini 1.064 baris → jaga `< 1.150` baris dengan meletakkan helper/test flag baru di submodul/file terpisah).
- Wajib Linux kernel-doc, komentar `// SAFETY:` di atas setiap blok `unsafe`, dan compile-time `size_of`/`offset_of!` assert untuk setiap struct ABI `#[repr(C)]`.
- Selalu teruskan `< /dev/null` dan `WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0` saat menjalankan game atau `/usr/bin/spectacle`.

## Review Focus

- **`NtAllocateVirtualMemory` (`0x18`) alamat tetap bentrok (`STATUS_CONFLICTING_ADDRESSES`), `zero_bits` meminta `< 4 GiB` (`STATUS_NO_MEMORY`), dan `NtFreeVirtualMemory` (`0x1E`) `MEM_RELEASE` dengan `RegionSize != 0`**: `NtAllocateVirtualMemory` tidak boleh diam-diam merelokasi `BaseAddress != 0` pada `MEM_RESERVE` atau merusak `STATIC_EXCLUDE_LEN = 4 GiB`, dan tidak boleh mengubah `kernel32!VirtualAlloc` milik HSR/ZZZ (dipin di Task 4).
- **Parser `.rsrc` PE korup (siklus offset direktori, `NameOffset` / `OffsetToData` di luar batas `rsrc_size`, string `#123` vs ID numerik)**: `find_resource_in_mapped_image` wajib membatasi kedalaman tepat 3 tingkat, menolak OOB/overflow tanpa panic, dan lulus Miri (dipin di Task 3 & Task 4).
- **Pencocokan `virtual_files` pada batas separator path (mencegah false match substring) dan direktori kosong tanpa berkas fisik**: `HostFilesystem` wajib memverifikasi `foo_usebitmap.flag` TIDAK cocok terhadap `usebitmap.flag`, sementara `D:\Client\Binaries\Win64\ThirdParty\...\usebitmap.flag` dan `D:\ThirdParty\...\usebitmap.flag` keduanya cocok dan terbuka read-only 0-byte meski absen di disk (dipin di Task 3 & Task 4).
- **`system32_override_dlls` mengungguli path lokal eksplisit (`D3D12\D3D12Core.dll` → `C:\windows\system32\d3d12core.dll`) dan `disabled_exes` menolak spawn child secara bersih**: `ModuleLoader` wajib memilih `system32` lebih dulu saat basename ada di daftar override (tanpa memengaruhi DLL non-override), dan `CreateProcessW` mengembalikan `0` + `ERROR_ACCESS_DENIED` untuk basename yang diblokir (dipin di Task 4 & Task 5).
- **`winmm!timeSetEvent` / `timeKillEvent` lifecycle & `GetCurrentThreadStackLimits` pada TEB thread aktif**: timer callback tidak boleh leak/hang saat `timeKillEvent` dipanggil, dan `GetCurrentThreadStackLimits` mengembalikan `low < high` valid sesuai `TEB` (dipin di Task 4).

---

### Task 1: Siapkan Lab Validasi `/tmp/wuwa_lab/` & Pasang Fondasi Kontrak Wine

**Files (HANYA di `/tmp/wuwa_lab/` — NOL perubahan di repo git!):**
- Create dir: `/tmp/wuwa_lab/` (salinan bersih `main`)
- Modify di `/tmp/wuwa_lab/`: fondasi §5.1–§5.4 (`portable-executable/src/resource.rs`, `windows-runtime/src/core/compat_config.rs`, `linux-host/src/win32/ntdll/virtual_mem.rs`, `nt_syscall_trap.rs`, `kernel32/resources.rs`, `winmm.rs`, `shlwapi.rs`, `filesystem.rs`, `module_loader/loader.rs`, `ext_process.rs`, `wayland-runner/src/{profile.rs,cli.rs,main.rs}`, `profiles/wuwa.conf`).

**Interfaces:**
- Consumes: Repo `main` (`4e04473`), `build/runtime-dlls/` (DXVK + vkd3d-proton), `tools/steam-shim/build/steam.exe`, referensi READ-ONLY Wine/`dwproton`/`dolphin-proton`.
- Produces: Binary uji `/tmp/wuwa_lab/target/release/dolphin-shadow` yang sudah membebaskan blocker `ssn=0x18`, `.rsrc` `Wuthering Waves.exe`, 4 simbol `coreclr.dll`, dan override `d3d12core.dll` untuk iterasi diagnostik Task 2.

- [ ] **Step 1: Salin `main` ke `/tmp/wuwa_lab/` (tanpa menyentuh git repo / belum membuat worktree)**

Run:
```bash
rm -rf /tmp/wuwa_lab /tmp/wuwa_pfx_dx11 /tmp/wuwa_pfx_dx12 && mkdir -p /tmp/wuwa_lab && \
rsync -a --exclude='.git' --exclude='.worktrees' --exclude='target' --exclude='dist' --exclude='.superpowers' \
  /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/ /tmp/wuwa_lab/ && \
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow worktree list
```
Expected: `/tmp/wuwa_lab/Cargo.toml` dan `/tmp/wuwa_lab/build/runtime-dlls/` ada; `git worktree list` TIDAK menampilkan `.worktrees/wuwa-support`.

- [ ] **Step 2: Pasang fondasi §5.1–§5.4 di `/tmp/wuwa_lab/` sesuai kontrak Wine (`wine-cachyos`)**

Rujuk langsung `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/build/src/wine-cachyos/dlls/ntdll/unix/virtual.c`, `dlls/ntdll/resource.c`, dan `dlls/winmm/time.c` (READ-ONLY) saat menulis fondasi di `/tmp/wuwa_lab/`:
1. Direct NT VM syscalls (`0x18` `NtAllocateVirtualMemory`, `0x1E` `NtFreeVirtualMemory`, `0x6B` `NtAllocateVirtualMemoryEx` 7-arg) di `ntdll/virtual_mem.rs` + `nt_syscall_trap.rs`.
2. Parser PE `.rsrc` (`portable-executable/src/resource.rs`) + `FindResourceA/W`, `FindResourceExA/W`, `LoadResource`, `LockResource`, `SizeofResource` di `kernel32`.
3. Simbol CoreCLR & bootstrapper: `GetCurrentThreadStackLimits`, `CancelSynchronousIo`, `K32EnumDeviceDrivers`, `K32GetDeviceDriverBaseNameW`, `winmm!timeGetDevCaps`/`timeSetEvent`/`timeKillEvent`, `shlwapi!PathFileExistsA/W`.
4. Ekstensi profil & VFS: `disabled_exes`, `system32_override_dlls`, `virtual_files` (suffix matching pada batas separator), dan `/tmp/wuwa_lab/profiles/wuwa.conf` (`default_args = -krqlv=uhd -SkipSplash`).

- [ ] **Step 3: Build release di `/tmp/wuwa_lab/` dan jalankan probe awal DX11 (`Client-Win64-Shipping.exe -dx11` & `Wuthering Waves.exe -dx11`)**

Run:
```bash
cd /tmp/wuwa_lab && cargo build --release -p wayland-runner && \
WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
timeout -k 5 35 target/release/dolphin-shadow PROFILE=wuwa --trace-loader \
  PREFIX=/tmp/wuwa_pfx_dx11 "/home/budicuy/Game/wuwa/Client/Binaries/Win64/Client-Win64-Shipping.exe" -dx11 \
  < /dev/null > /tmp/wuwa_lab_dx11.log 2>&1; echo "RC=$?" && tail -n 50 /tmp/wuwa_lab_dx11.log
```
Expected: Binary selesai di-build; `ssn=0x18` (`NtAllocateVirtualMemory`) tidak lagi gagal `NT-SYSCALL-MISS` dan proses melaju melewati titik unpacker lama (`0x6ff4aa`) untuk mengungkap daftar kebutuhan runtime berikutnya.

---

### Task 2: Validasi Tuntas `/tmp/wuwa_lab/` (DX11 & DX12 hingga Bukti Screenshot Layar Login & 3D World)

**Files (HANYA di `/tmp/wuwa_lab/` — NOL perubahan di repo git!):**
- Modify di `/tmp/wuwa_lab/`: hanya file yang diperlukan berdasarkan bukti log/crash/trace nyata.
- Create: `/tmp/wuwa_lab/verified_changes.md` (daftar eksak perubahan minimal yang terbukti terpakai — dasar port bersih Task 3–5).

**Interfaces:**
- Consumes: `/tmp/wuwa_lab/target/release/dolphin-shadow`, `/home/budicuy/Game/wuwa` (READ-ONLY), referensi Wine/`dwproton`/`dolphin-proton` (READ-ONLY), `gdb`/`llvm-symbolizer`/`.pdata`.
- Produces:
  - Bukti screenshot nyata tampilan **halaman login** Wuthering Waves di DX11 (`-dx11`) dan DX12 (`-dx12`) (diperiksa langsung via `read_file`).
  - Bukti screenshot nyata **3D world** DX11 & DX12 (setelah pengguna login manual saat jendela login tampil, diperiksa langsung via `read_file`).
  - Catatan `/tmp/wuwa_lab/verified_changes.md` yang memilah setiap perubahan minimal valid (nol eksperimen sisa).

- [ ] **Step 1: Iterasi diagnosis & perbaikan DX11 di `/tmp/wuwa_lab/` hingga layar login tampil (bukti screenshot)**

1. Analisis setiap `[MISS]`, `[NT-SYSCALL-MISS]`, atau `[CRASH]` dari `/tmp/wuwa_lab_dx11.log` menggunakan `gdb` / `llvm-symbolizer` / `.pdata` (`AGENTS.md` §9) serta kontrak eksak di `wine-cachyos` / `dwproton` (READ-ONLY).
2. Implementasikan perbaikan minimal bersih di `/tmp/wuwa_lab/`, rebuild, dan uji ulang hingga `vkQueuePresentKHR` aktif stabil dan tampilan **halaman login Wuthering Waves** muncul di jendela Wayland.
3. Ambil screenshot via `WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 /usr/bin/spectacle -b -f -n -o /tmp/wuwa_lab_dx11_login.png` dan **periksa visual langsung lewat `read_file`** (bukan hanya melihat log frame).
4. Uji juga peluncuran lewat `Wuthering Waves.exe -dx11` untuk memastikan `.rsrc` bootstrapper meneruskan argumen dan menembus ke proses anak dengan mulus.

Expected: Screenshot `/tmp/wuwa_lab_dx11_login.png` menampilkan halaman login Wuthering Waves dengan jelas (nol crash, nol layar hitam/putih kosong).

- [ ] **Step 2: Verifikasi DX12 (`-dx12`) di `/tmp/wuwa_lab/` hingga layar login tampil (bukti screenshot)**

Run:
```bash
WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
timeout -k 5 60 /tmp/wuwa_lab/target/release/dolphin-shadow PROFILE=wuwa --trace-loader \
  PREFIX=/tmp/wuwa_pfx_dx12 "/home/budicuy/Game/wuwa/Client/Binaries/Win64/Client-Win64-Shipping.exe" -dx12 \
  < /dev/null > /tmp/wuwa_lab_dx12.log 2>&1
```
Tangani setiap celah DX12/DXGI/Vulkan (`vkd3d-proton` `d3d12.dll`/`d3d12core.dll` override atas `D3D12/D3D12Core.dll` lokal) hingga halaman login DX12 tampil jernih dan terverifikasi screenshot `/tmp/wuwa_lab_dx12_login.png` via `read_file`.

Expected: `vkd3d-proton` aktif (bukan Agility SDK lokal), `vkQueuePresentKHR` `rc=0`, screenshot `/tmp/wuwa_lab_dx12_login.png` menampilkan layar login Wuthering Waves.

- [ ] **Step 3: Verifikasi Login Kuro SDK & Tembus 3D World (DX11 & DX12) bersama pengguna**

1. Pastikan jalur login Kuro SDK (`KRWebClient.exe` / `KRWebRender.exe` + `usebitmap.flag` virtual + `KRSDKExternal.exe` disabled) merespons input login tanpa layar putih.
2. Jalankan jendela interaktif untuk login manual pengguna pada DX11 (lalu DX12), tutup celah runtime pasca-login (Wwise/XAudio2, jaringan, CoreCLR/Sharphereal, shader) bila muncul, hingga karakter masuk **3D world** di kedua mode dan terverifikasi screenshot `/tmp/wuwa_lab_dx11_world.png` & `/tmp/wuwa_lab_dx12_world.png` via `read_file`.

Expected: Bukti screenshot 3D world DX11 & DX12 valid.

- [ ] **Step 4: Audit & tulis daftar minimal `/tmp/wuwa_lab/verified_changes.md`**

Bandingkan `diff -ru` antara repo `main` dan `/tmp/wuwa_lab/crates/` + `profiles/`, buang segala kode percobaan/log debug/stub yang tidak benar-benar terpakai, dan catat daftar final fungsi/modul minimal beserta bukti kebutuhannya di `/tmp/wuwa_lab/verified_changes.md`.

Expected: Daftar perubahan minimal bersih, nol nama game di `crates/`, siap di-port dengan TDD ke worktree baru.

---

### Task 3: Buat Worktree Bersih `.worktrees/wuwa-support` & Port Modul Murni `#![no_std]` (`portable-executable` & `windows-runtime`)

**Files (di `.worktrees/wuwa-support` — branch `feat/wuwa-support` dari `main`):**
- Create: `crates/portable-executable/src/resource.rs`
- Modify: `crates/portable-executable/src/header.rs` (ekspor `RESOURCE_DIRECTORY_INDEX = 2`), `crates/portable-executable/src/lib.rs`
- Modify: `crates/windows-runtime/src/core/compat_config.rs` (`disabled_exes`, `system32_override_dlls`, `virtual_files` + helper suffix boundary matching `path_matches_virtual_suffix`)
- Modify: `crates/windows-runtime/src/symbols/` (tambahkan seluruh simbol baru tervalidasi dari `/tmp/wuwa_lab/verified_changes.md`)

**Interfaces:**
- Consumes: `portable_executable::{DataDirectory, PortableExecutableError, RelativeVirtualAddress}`, `smallvec::SmallVec`.
- Produces:
  - `portable_executable::RESOURCE_DIRECTORY_INDEX: usize = 2`
  - `portable_executable::resource::{ImageResourceDirectory, ImageResourceDirectoryEntry, ImageResourceDataEntry, ResourceId, ResourceDataLocation, find_resource_in_mapped_image, parse_int_or_hash_resource_id}`
  - `windows_runtime::core::compat_config::{CompatOptions, path_matches_virtual_suffix}`

- [ ] **Step 1: Buat worktree bersih `.worktrees/wuwa-support` dari `main`**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
git worktree add .worktrees/wuwa-support -b feat/wuwa-support main && \
WT=/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/.worktrees/wuwa-support && \
mkdir -p "$WT/build" "$WT/fixtures/dx12-smoke" "$WT/tools/steam-shim" && \
cp -r build/runtime-dlls "$WT/build/" && cp -r fixtures/dx12-smoke/build "$WT/fixtures/dx12-smoke/" && cp -r tools/steam-shim/build "$WT/tools/steam-shim/"
```
Expected: Worktree `.worktrees/wuwa-support` berada di `HEAD` `main` dengan working tree bersih.

- [ ] **Step 2: Tulis unit test RED untuk parser `.rsrc` & `compat_config` suffix matching**

1. Di `crates/portable-executable/src/resource.rs`: tulis test RED `resource_parser_finds_id_and_named_entries_and_rejects_corrupt_or_oob`:
   - Happy path: cari `RT_RCDATA (10)` + `Id(201)` (`lang = 0` fallback bahasa pertama) dan entry bernama UTF-16LE case-insensitive.
   - Edge case: `parse_int_or_hash_resource_id("#201")` → `Id(201)`, `lang` spesifik vs fallback.
   - Error/corrupt path: direktori terpotong, `OffsetToData` / `NameOffset` OOB melewati `rsrc_size`, entri subdirektori menunjuk balik ke offset 0 (uji batas kedalaman tepat 3 tanpa infinite loop).
2. Di `crates/windows-runtime/src/core/compat_config.rs`: tulis test RED `compat_config_virtual_suffix_matches_separator_boundary_only`:
   - `path_matches_virtual_suffix(r"D:\Client\Binaries\Win64\ThirdParty\KrPcSdk_Global\KRSDKRes\KRSDKWebViewOSR\usebitmap.flag", "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag")` == `true`.
   - `path_matches_virtual_suffix(r"D:\ThirdParty\KrPcSdk_Global\KRSDKRes\KRSDKWebViewOSR\usebitmap.flag", "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag")` == `true`.
   - `path_matches_virtual_suffix(r"D:\XThirdParty\KrPcSdk_Global\KRSDKRes\KRSDKWebViewOSR\usebitmap.flag", "ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag")` == `false` (batas separator wajib!).

- [ ] **Step 3: Verifikasi RED**

Run: `cargo test -p portable-executable resource_parser && cargo test -p windows-runtime compat_config_virtual_suffix`
Expected: FAIL.

- [ ] **Step 4: Implementasikan `resource.rs`, `compat_config.rs`, dan pembaruan katalog `symbols/`**

Lengkapi compile-time `size_of`/`offset_of!` assert untuk `ImageResourceDirectory` (16B), `ImageResourceDirectoryEntry` (8B), `ImageResourceDataEntry` (16B), nol `unsafe`, nol `.unwrap()`/`.expect()`.

- [ ] **Step 5: Verifikasi GREEN, clippy, dan Miri**

Run:
```bash
cargo test -p portable-executable -p windows-runtime \
  && cargo clippy -p portable-executable -p windows-runtime --all-targets -- -D warnings \
  && cargo +nightly miri test -p portable-executable -p windows-runtime -- resource_parser compat_config
```
Expected: semua test PASS, clippy 0 warning, Miri 0 UB / 0 leak.

- [ ] **Step 6: Commit Task 3**

```bash
git add crates/portable-executable/ crates/windows-runtime/
git commit -m "feat(pe,windows-runtime): add no_std PE .rsrc parser, generic compat overrides, and verified symbols"
```

---

### Task 4: Port Bersih `linux-host` (Direct NT VM Syscalls, Win32 `.rsrc`, CoreCLR/Bootstrapper, VFS/Loader Overrides, & Temuan Minimal Lab)

**Files (di `.worktrees/wuwa-support`):**
- Create: `crates/linux-host/src/win32/ntdll/virtual_mem.rs` (menjaga `ntdll/mod.rs <= 1.200` baris)
- Create: `crates/linux-host/src/win32/kernel32/resources.rs`
- Modify: `crates/linux-host/src/platform/nt_syscall_trap.rs` (`0x18`, `0x1E`, `0x6B`)
- Modify: `crates/linux-host/src/win32/ntdll/mod.rs` (deklarasi `pub(crate) mod virtual_mem;` & 6 ekspor `Nt*/Zw*`)
- Modify: `crates/linux-host/src/runtime/module_loader/` (simpan `rsrc_dir` pada `LoadedImageData`, `system32_override_dlls` di `resolve_dll_path_with_fallbacks`)
- Modify: `crates/linux-host/src/platform/filesystem.rs` (`virtual_files` suffix interception untuk `stat_entry`/`open_file` 0-byte read-only)
- Modify: `crates/linux-host/src/win32/kernel32/{mod.rs,stubs.rs,ext_process.rs}` (wire `.rsrc`, `GetCurrentThreadStackLimits`, `CancelSynchronousIo`, `K32EnumDeviceDrivers`, `K32GetDeviceDriverBaseNameW`, `disabled_exes` pada `CreateProcessW`)
- Modify: `crates/linux-host/src/win32/misc/winmm.rs` (`timeGetDevCaps`, `timeSetEvent`, `timeKillEvent`) & `crates/linux-host/src/win32/shell/shlwapi.rs` (`PathFileExistsA/W`)
- Modify: file `linux-host` tambahan yang tercantum di `/tmp/wuwa_lab/verified_changes.md` (hanya yang terbukti terpakai!).

**Interfaces:**
- Consumes: `portable_executable::resource::*`, `windows_runtime::core::compat_config::{CompatOptions, path_matches_virtual_suffix}`.
- Produces:
  - `linux_host::win32::ntdll::virtual_mem::{ntdll_zw_allocate_virtual_memory, ntdll_zw_free_virtual_memory, ntdll_zw_allocate_virtual_memory_ex}`
  - `linux_host::win32::kernel32::resources::{k32_find_resource_a, k32_find_resource_w, k32_find_resource_ex_a, k32_find_resource_ex_w, k32_load_resource, k32_lock_resource, k32_sizeof_resource}`
  - Perilaku VFS `virtual_files`, loader `system32_override_dlls`, `CreateProcessW` `disabled_exes`, dan simbol CoreCLR/bootstrapper.

- [ ] **Step 1: Tulis unit test RED untuk seluruh komponen `linux-host` (mem-pin seluruh Review Focus)**

1. `nt_virtual_mem_alloc_commit_free_strict_fixed_addr_and_zero_bits_bounds`:
   - `NtAllocateVirtualMemory` (`0x18`) alokasi `BaseAddress = 0` → `STATUS_SUCCESS`, tulis+baca memori, lalu `NtFreeVirtualMemory` (`0x1E`) `MEM_RELEASE` dengan `RegionSize != 0` → `STATUS_INVALID_PARAMETER`, dan `RegionSize == 0` → `STATUS_SUCCESS`.
   - `BaseAddress != 0` pada rentang sudah ditempati (atau `< GUEST_VA_MIN`) dengan `MEM_RESERVE` → `STATUS_CONFLICTING_ADDRESSES` (tanpa relokasi diam-diam).
   - `zero_bits = 32` (meminta `< 4 GiB`) → `STATUS_NO_MEMORY` (menjaga `STATIC_EXCLUDE_LEN = 4 GiB`).
   - `NtAllocateVirtualMemoryEx` (`0x6B`) 7-argumen → `STATUS_SUCCESS`.
2. `kernel32_resources_and_coreclr_winmm_shlwapi_contracts`:
   - Uji `FindResourceW` / `LoadResource` / `LockResource` / `SizeofResource` pada image PE sintetis dengan `.rsrc` `RT_RCDATA id=201`.
   - Uji `GetCurrentThreadStackLimits` (`low < high`), `CancelSynchronousIo` (`0` + `ERROR_NOT_FOUND`), `timeGetDevCaps` (`wPeriodMin == 1`), `timeSetEvent` + `timeKillEvent` (callback terpicu & cleanup tanpa leak/hang), `PathFileExistsW`.
3. `compat_overrides_virtual_files_disabled_exes_and_system32_priority`:
   - Uji `HostFilesystem` dengan direktori temp **kosong** (tidak ada berkas fisik!) + `virtual_files = ["ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag"]` → `stat_entry` & `PathFileExistsW` mengembalikan ada (`size == 0`), sementara `XThirdParty/...` mengembalikan tidak ada; nol berkas baru tercipta di disk.
   - Uji `ModuleLoader::resolve_dll_path_with_fallbacks` dengan `system32_override_dlls = ["d3d12core.dll"]` dan berkas tiruan di `<exe_dir>/D3D12/D3D12Core.dll` vs `<prefix>/drive_c/windows/system32/d3d12core.dll` → memilih `system32` lebih dulu.
   - Uji `disabled_exes` menolak spawn basename target dengan `ERROR_ACCESS_DENIED`.
4. Tambah unit test RED untuk setiap item tambahan tervalidasi di `/tmp/wuwa_lab/verified_changes.md` (bagian `linux-host`).

- [ ] **Step 2: Verifikasi RED**

Run: `cargo test -p linux-host -- nt_virtual_mem kernel32_resources compat_overrides`
Expected: FAIL.

- [ ] **Step 3: Implementasikan seluruh modul `linux-host` secara bersih**

Pastikan seluruh file di bawah batas hard cap `1.000` prod / `1.200` total (`wc -l`), komentar `// SAFETY:` lengkap, dan nol nama game di dalam `crates/linux-host/`.

- [ ] **Step 4: Verifikasi GREEN & clippy**

Run:
```bash
cargo test -p linux-host \
  && cargo clippy --workspace --all-targets -- -D warnings
```
Expected: semua test `linux-host` PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add NT VM syscalls, PE .rsrc APIs, CoreCLR/winmm/shlwapi symbols, and VFS/loader overrides"
```

---

### Task 5: Port Bersih `wayland-runner` (`profile.rs`, `cli.rs`, `main.rs`, `profiles/wuwa.conf`, & Temuan Minimal Lab)

**Files (di `.worktrees/wuwa-support`):**
- Modify: `crates/wayland-runner/src/profile.rs` (tambah parsing `disabled_exes`, `system32_override_dlls`, `virtual_files`)
- Modify: `crates/wayland-runner/src/cli.rs` (minimal edit agar tetap `< 1.150` baris total: `--disable-exe=`, `--system32-override=`, `--virtual-file=`)
- Modify: `crates/wayland-runner/src/main.rs` (wiring `ProfileConfig` + CLI flags → `CompatOptions` & `forwarded_flags`)
- Create: `profiles/wuwa.conf`
- Modify: file `wayland-runner` tambahan yang tercantum di `/tmp/wuwa_lab/verified_changes.md` (hanya yang terbukti terpakai!).

**Interfaces:**
- Consumes: `windows_runtime::core::compat_config::CompatOptions`, `crate::profile::ProfileConfig`.
- Produces:
  - Dukungan lengkap `PROFILE=wuwa` (dan auto-match `Wuthering Waves.exe` / `Client-Win64-Shipping.exe`) dengan `default_args = -krqlv=uhd -SkipSplash`, `disabled_exes = KRSDKExternal.exe`, `system32_override_dlls = d3d12.dll, d3d12core.dll`, `virtual_files = ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag`.
  - Forwarding penuh `--disable-exe=`, `--system32-override=`, `--virtual-file=` ke proses anak PE.

- [ ] **Step 1: Tulis unit test RED di `crates/wayland-runner/src/profile.rs`**

Tulis test RED `profile_parses_override_keys_and_cli_forwards_compat_lists`:
- `parse_profile_conf` mem-parse `disabled_exes`, `system32_override_dlls`, `virtual_files` (CSV, whitespace trim, tolak entri kosong).
- `parse_run_args` mem-parse & meneruskan `--disable-exe=`, `--system32-override=`, `--virtual-file=` ke `forwarded_flags`.
- `profiles/wuwa.conf` ter-parse bersih, mencocokkan `Wuthering Waves.exe` dan `Client-Win64-Shipping.exe`, memuat `-krqlv=uhd` dan `-SkipSplash` di `default_args`, serta tidak memuat env Steam.
- Tambah unit test RED untuk setiap item tambahan `wayland-runner` dari `/tmp/wuwa_lab/verified_changes.md`.

- [ ] **Step 2: Verifikasi RED**

Run: `cargo test -p wayland-runner profile_parses_override_keys -- --test-threads=1`
Expected: FAIL.

- [ ] **Step 3: Implementasikan perubahan `profile.rs`, `cli.rs`, `main.rs`, `profiles/wuwa.conf`, dan item `wayland-runner` tervalidasi**

Pastikan `wc -l crates/wayland-runner/src/cli.rs` tetap `< 1.150` baris total dan nol nama game di dalam `crates/wayland-runner/src/`.

- [ ] **Step 4: Verifikasi GREEN & clippy**

Run:
```bash
cargo test -p wayland-runner -- --test-threads=1 \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && wc -l crates/wayland-runner/src/cli.rs crates/linux-host/src/win32/ntdll/mod.rs
```
Expected: semua test `wayland-runner` PASS, clippy 0 warning, seluruh file di bawah hard cap 1.200 baris.

- [ ] **Step 5: Commit Task 5**

```bash
git add crates/wayland-runner/ profiles/wuwa.conf
git commit -m "feat(wayland-runner,profiles): add generic override profile keys and Wuthering Waves profile"
```

---

### Task 6: Gerbang Verifikasi Penuh Worktree Bersih, Tarball, Live DX11/DX12 Screenshot, & Zero-Regression

**Files:**
- Verify only (perbaikan TDD hanya jika ditemukan kegagalan).

**Interfaces:**
- Consumes: Binary worktree `.worktrees/wuwa-support/target/release/dolphin-shadow`, `scripts/package-release.sh`, `/home/budicuy/Game/wuwa` (READ-ONLY), `/mnt/SSD_Data/GAME/{ZZZ,HSR}` (READ-ONLY).
- Produces: Bukti segar lulus 100% seluruh gerbang kualitas (clippy, 5-crate test suite, Miri, tarball `.tar.zst`, screenshot live WuWa DX11 & DX12 dari tarball ekstrak, zero-regression `dx12_smoke.exe`, ZZZ, HSR, dan `/tmp/wuwa_lab/` terhapus bersih).

- [ ] **Step 1: Jalankan clippy, full workspace tests, dan full Miri**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings \
  && cargo test -p portable-executable -p windows-runtime -p linux-host -p executable-runner \
  && cargo test -p wayland-runner -- --test-threads=1 \
  && cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: 0 warning, seluruh unit/E2E test 5 crate PASS, Miri 0 UB / 0 leak.

- [ ] **Step 2: Bangun ulang tarball rilis & verifikasi live WuWa DX11 + DX12 + Zero-Regression dari `/tmp`**

1. `bash scripts/package-release.sh --no-fetch && (cd dist && sha256sum -c *.sha256)` — pastikan `profiles/wuwa.conf` ikut terkemas di dalam tarball dan `file target/release/dolphin-shadow` masih `with debug_info`.
2. Ekstrak tarball ke `/tmp/verify_wuwa_dist/`.
3. Uji `dolphin-shadow doctor` → exit `0`.
4. Uji **WuWa DX11 (`-dx11`)** & **WuWa DX12 (`-dx12`)** (lewat `Wuthering Waves.exe` dan `Client-Win64-Shipping.exe`) dari binary tarball ekstrak → verifikasi `vkQueuePresentKHR` `rc=0`, nol crash, dan **verifikasi visual screenshot halaman login & 3D world langsung via `read_file`**.
5. Uji zero-regression dari tarball ekstrak: `dx12_smoke.exe` (`PASS: dx12-smoke-present`), **ZZZ (`PROFILE=zzz`)** (`SCM=0`, `CRASH=0`, `MISS=0`, screenshot login via `read_file`), dan **HSR (`PROFILE=hsr`)** (`CRASH=0`, `MISS=0`, screenshot via `read_file`).

- [ ] **Step 3: Bersihkan seluruh direktori uji & lab sementara, verifikasi integritas**

Run:
```bash
rm -rf /tmp/wuwa_lab /tmp/wuwa_pfx_dx11 /tmp/wuwa_pfx_dx12 /tmp/wuwa_lab_*.log /tmp/wuwa_lab_*.png \
       /tmp/verify_wuwa_dist /tmp/verify_wuwa_* \
  && sha256sum /tmp/hsr_live/user_registry.bin \
  && file target/release/dolphin-shadow | grep -q "with debug_info" \
  && git status -sb
```
Expected: SHA-256 `/tmp/hsr_live/user_registry.bin` tepat `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`, `/tmp/wuwa_lab` bersih, `debug_info` utuh, working tree bersih. Siap untuk whole-branch review akhir sebelum meminta persetujuan merge ke `main`.
