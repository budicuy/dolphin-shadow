# Wine-Verified ZZZ v3.4.0 & HSR Zero-Regression Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Membangun ulang dukungan kompatibilitas kontrak Wine dari baseline `main` (`bc998c1`) melalui laboratorium sandbox sementara `/tmp/ds_lab` terlebih dahulu hingga **HSR lulus 3×/3× tanpa regresi** dan **ZZZ v3.4.0 (`-force-d3d11`) menampilkan layar login dengan bukti screenshot KDE Wayland asli**, lalu mem-port implementasi bersih berbasis TDD ke worktree baru `.worktrees/wine-verified-zzz` tanpa merge ke `main`.

**Architecture:** Dua fase terpisah tegas: **Fase 1 (`/tmp/ds_lab`)** memetakan & memverifikasi 100% perilaku nyata HSR + ZZZ memakai 6 blok kontrak yang diambil langsung dari kode sumber Wine (`dolphin-proton/build/src/wine-cachyos/`): Single Process `PEB`, Single Source of Truth `PEB->Ldr` tanpa kebocoran sentinel host `0x55...`, `VirtualAlloc` 64 KiB + guest VA `< 0x5000_0000_0000` + SUD NT syscall trap, `steam.exe` shim + IPC parent PID, AFD socket state machine (`WSAEventSelect`/`FIONBIO`), dan `wintrust` minimal-first + API dinamis ZZZ. **Fase 2 (`.worktrees/wine-verified-zzz`)** mem-port hanya solusi yang sudah terbukti di Fase 1 dalam commit kecil per subsistem dengan TDD, Miri, `clippy -D warnings`, dan Dual Gate final.

**Tech Stack:** Rust (`#![no_std]` + `alloc` pada 4 crate inti `portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`; `std` hanya pada `wayland-runner` & `tools/steam-shim`), Linux raw syscalls (`PR_SET_SYSCALL_USER_DISPATCH`, `process_vm_readv/writev`, `poll`, `eventfd2`, `ntsync`), Vulkan/Wayland + DXVK (`msvcrt`-linked), `/usr/bin/spectacle` (KDE Wayland screenshot).

**Spec:** [wine-verified-zzz-design.md](file:///home/budicuy/.gemini/antigravity/brain/8fa41fe6-7b41-400b-910e-018ecabb6ac8/wine-verified-zzz-design.md)

## Global Constraints

- Base commit wajib `main` (`bc998c1`); working tree utama `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` dilarang diubah dan **nol merge ke `main`**.
- Path READ-ONLY (dilarang diubah): `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`, `.worktrees/zzz-dx11-login`, `.worktrees/wine-contract-core`, `/mnt/SSD_Data/GAME/HSR/`, `/mnt/SSD_Data/GAME/ZZZ/`.
- Integritas wajib: `/tmp/hsr_live/user_registry.bin` SHA-256 harus selalu `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`.
- **Aturan Sandbox-First:** dilarang membuat `.worktrees/wine-verified-zzz` atau menulis kode produksi ke worktree baru sebelum Fase 1 di `/tmp/ds_lab` 100% lulus **HSR Gate 3×/3×** dan **ZZZ Gate (screenshot layar login diverifikasi visual via `read_file`)**.
- Aturan `AGENTS.md` (wajib 100% di Fase 2): baris 1 `// Copyright (c) budicuy by dolphin developer 2026`, `#![no_std]` di 4 crate inti (tanpa `std`/`libc`/`alloc::format!`), nol `#[allow(...)]`, nol `.unwrap()`/`.expect()` di kode produksi crate inti, `// SAFETY:` pada setiap `unsafe`, kernel-doc pada item publik/non-trivial, `size_of`/`offset_of!` asserts pada semua struct ABI, Miri 0 UB / 0 leak (`portable-executable` & `windows-runtime`), `clippy --workspace --all-targets -- -D warnings` bersih, ukuran file `<= 1000` baris produksi (`<= 1200` total).
- Lingkungan grafis & non-interaktif: `WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0`, selalu alihkan `< /dev/null` saat meluncurkan game, DXVK uji disalin read-only dari `/tmp/hsr_live/drive_c/windows/system32/{d3d11.dll,dxgi.dll}`.
- Unit test `wayland-runner` `win32::user32::tests` dijalankan dengan `-- --test-threads=1` (baseline queue global).

## Review Focus

1. **`WSAEventSelect(sock, NULL, 0)` diikuti drain `recv()` + `ioctlsocket(FIONBIO, 0)` saat `event_mask != 0`:** harus mengembalikan `WSAEWOULDBLOCK` (nol hang di `poll(..., -1)`) dan menolak `FIONBIO(0)` dengan `WSAEINVAL (10022)` selama `event_mask != 0` → dipaku oleh test di **Task 8**.
2. **`K32EnumProcessModules[Ex]` & `GetModuleFileNameW` saat 40+ builtin terdaftar tetapi belum dimuat:** dilarang keras mengembalikan sentinel pointer host (`>= 0x5000_0000_0000` / `0x55...`) atau path builtin yang belum masuk `PEB->Ldr` → dipaku oleh test di **Task 5**.
3. **`VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, prot)` untuk `size` non-kelipatan 64 KiB (mis. `0x1000`):** alamat kembali wajib kelipatan `0x1_0000` dan `< 0x5000_0000_0000` → dipaku oleh test di **Task 6**.
4. **Thread child via `CreateThread`:** `ThreadControlBlock` stack range (`resolved_limit`, `resolved_base`) dan `teb_base` wajib terisi sebelum fungsi user dijalankan (mencegah `SIGSEGV` Boehm GC) → dipaku oleh test di **Task 4**.
5. **Kombinasi `--use-steam-shim` + `--block-first-net-req` + `--emulate-parent-process=steam.exe`:** `C:\windows\system32\steam.exe` melewati `BLOCK_FIRST_REQ` & `STUB_WINTRUST`, `--block-first-net-req` diteruskan 1-hop ke child langsung saja, dan `--emulate-parent-process` dilepas untuk child → dipaku oleh test di **Task 7**.

---

## File Structure Map (Target Fase 2 di `.worktrees/wine-verified-zzz`)

- **Blok 1 (`ProcessPeb` & Thread Bootstrap):**
  - Create: `crates/linux-host/src/runtime/thread/process_peb.rs`
  - Modify: `crates/linux-host/src/runtime/thread/{mod.rs,teb_peb.rs,context.rs,bootstrap.rs,tests_context.rs}`, `crates/linux-host/src/runtime/image_loader.rs`, `crates/linux-host/src/win32/kernel32/ext_env.rs`, `crates/wayland-runner/src/{main.rs,win32/winhttp/transport.rs}`, `crates/executable-runner/src/main.rs`
- **Blok 2 (Single Source `PEB->Ldr` & Real PE64 Builtins):**
  - Create: `crates/windows-runtime/src/core/pe_synth.rs`, `crates/linux-host/src/runtime/thread/ldr_list.rs`, `crates/linux-host/src/win32/export_tables.rs`
  - Modify: `crates/windows-runtime/src/core/{mod.rs,module_table.rs}`, `crates/linux-host/src/runtime/module_loader/{imports.rs,loader.rs,tests.rs}`, `crates/linux-host/src/win32/{pe_export_image.rs,handles.rs,dwrite/mod.rs}`, `crates/linux-host/src/win32/kernel32/{stubs.rs,ext_types.rs,file_ops.rs}`
- **Blok 3 (Guest VA Arena, `VirtualAlloc` 64 KiB, SUD Trap, Core NT APIs):**
  - Create: `crates/linux-host/src/runtime/guest_va.rs`, `crates/linux-host/src/platform/nt_syscall_trap.rs`, `crates/windows-runtime/src/core/smbios.rs`, `crates/linux-host/src/win32/ntdll/{system_info.rs,process_info.rs,file_section.rs,registry.rs}` (sesuai cakupan teruji Fase 1)
  - Modify: `crates/linux-host/src/platform/{mod.rs,crash_handler.rs,syscall/mem.rs,syscall/proc.rs}`, `crates/linux-host/src/win32/kernel32/memory.rs`, `crates/linux-host/src/win32/ntdll/{mod.rs,zw_stubs.rs}`, `crates/linux-host/src/runtime/{mod.rs,process_manager.rs,thread/manager.rs}`
- **Blok 4 (`steam.exe` Shim, Cross-Process IPC Registry, CLI, Prefix Disk):**
  - Create: `tools/steam-shim/{main.rs,kernel32.def,build.sh}`, `crates/linux-host/src/ipc/process_registry.rs`, `crates/linux-host/src/platform/prefix_materializer.rs`
  - Modify: `crates/linux-host/src/{ipc/mod.rs,platform/mod.rs,platform/filesystem.rs,win32/kernel32/ext_path.rs}`, `crates/wayland-runner/src/{cli.rs,main.rs,backend/process/spawner.rs}`, `crates/windows-runtime/src/core/compat_config.rs`
- **Blok 5 (Wine AFD Socket State Machine `ws2_32`):**
  - Modify: `crates/linux-host/src/win32/ws2_32/{mod.rs,socket.rs,events.rs,reactor.rs,dns.rs,tests.rs}`
- **Blok 6 (`wintrust`, ANSI SCM, ZZZ Dynamic APIs & Delta Teruji Fase 1):**
  - Create: `crates/linux-host/src/win32/kernel32/compat_ansi.rs` (+ modul tambahan hanya jika terbukti diperlukan di `/tmp/ds_lab_verified_delta.md`)
  - Modify: `crates/linux-host/src/win32/crypt32/wintrust.rs`, `crates/linux-host/src/win32/advapi32/{scm.rs,registry_api.rs,tests_scm.rs}`, `crates/linux-host/src/win32/kernel32/{mod.rs,sys_misc.rs}`, `crates/windows-runtime/src/symbols/catalog_system_compat.rs`

---

## FASE 1 — Laboratorium Sandbox Sementara (`/tmp/ds_lab`)

> **Aturan Fase 1:** Semua pekerjaan dilakukan eksklusif di `/tmp/ds_lab` (worktree sementara detached dari `main` `bc998c1`). Tidak menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` maupun `.worktrees/`. Setiap temuan error diuji empiris (`strace -f`, `--trace-loader`, `--trace-module`, `objdump`, crash backtrace) dan dicocokkan langsung dengan kode sumber Wine (`dolphin-proton/build/src/wine-cachyos/`).

### Task 1: Setup Sandbox `/tmp/ds_lab`, Prefix Uji Bersih, & Baseline HSR 3×/3× Gate

**Files:**
- Sandbox: `/tmp/ds_lab` (detached worktree dari `bc998c1`)
- Prefixes: `/tmp/lab_hsr_pfx`, `/tmp/lab_zzz_pfx`

**Interfaces:**
- Produces: Binary baseline `/tmp/ds_lab/target/release/win64-wayland-runner` & helper verifikasi HSR Gate 3×/3×.

- [ ] **Step 1: Buat detached worktree sementara `/tmp/ds_lab` dari `bc998c1` dan siapkan prefix bersih HSR + ZZZ**

Run:
```bash
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow worktree add --detach /tmp/ds_lab bc998c1
for pfx in /tmp/lab_hsr_pfx /tmp/lab_zzz_pfx; do
  rm -rf "$pfx" && mkdir -p "$pfx/drive_c/windows/system32"
  cp -f /tmp/hsr_live/drive_c/windows/system32/{d3d11.dll,dxgi.dll} "$pfx/drive_c/windows/system32/"
done
sha256sum /tmp/hsr_live/user_registry.bin
```
Expected: `/tmp/ds_lab` berada di `bc998c1`, kedua prefix memiliki `d3d11.dll` (7.0M) + `dxgi.dll` (5.1M), dan SHA-256 `user_registry.bin` cocok `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`.

- [ ] **Step 2: Build release baseline di `/tmp/ds_lab` dan jalankan HSR Gate 3×/3×**

Run:
```bash
cargo build --manifest-path /tmp/ds_lab/Cargo.toml --release --bin win64-wayland-runner
for run in 1 2 3; do
  rm -rf /tmp/lab_hsr_pfx && mkdir -p /tmp/lab_hsr_pfx/drive_c/windows/system32
  cp -f /tmp/hsr_live/drive_c/windows/system32/{d3d11.dll,dxgi.dll} /tmp/lab_hsr_pfx/drive_c/windows/system32/
  env WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
    timeout -k 3 30 /tmp/ds_lab/target/release/win64-wayland-runner run \
    --prefix=/tmp/lab_hsr_pfx --emulate-parent-process=steam.exe \
    --block-first-net-req --stub-wintrust \
    -- /mnt/SSD_Data/GAME/HSR/StarRail.exe < /dev/null > "/tmp/lab_hsr_base_$run.log" 2>&1 || true
  echo "=== HSR BASE RUN $run ==="
  grep -E "CreateServiceW\(\"HoYoProtect\"|ioctl=0x81004000|Startup RegisterInputSystem|WASAPI|frame=#60|InitResult|LoginResult" "/tmp/lab_hsr_base_$run.log"
done
```
Expected: Ketiga run (3/3) mencetak seluruh sinyal: `CreateServiceW("HoYoProtect"`, `ioctl=0x81004000`, `Startup RegisterInputSystem`, `WASAPI`, `frame=#60`, `InitResult`, dan `LoginResult`.

---

### Task 2: Bangun 6 Blok Kontrak Wine di `/tmp/ds_lab` & Luluskan HSR Zero-Regression Gate 3×/3×

**Files:**
- Sandbox: `/tmp/ds_lab/crates/...` & `/tmp/ds_lab/tools/steam-shim/`

**Interfaces:**
- Consumes: Baseline `/tmp/ds_lab` (`bc998c1`) dari Task 1.
- Produces: Binary `/tmp/ds_lab/target/release/win64-wayland-runner` dengan seluruh 6 blok kontrak Wine aktif dan terbukti **3×/3× HSR Gate**.

- [ ] **Step 1: Terapkan Blok 1 & Blok 2 di `/tmp/ds_lab` (Single `ProcessPeb`, `set_stack_range`, Single-Source `PEB->Ldr`, `ntdll.dll` `e_lfanew = 0x78` `"Wine builtin DLL\0"`, nol sentinel `0x55...`)**

Pastikan:
- `run_child_bootstrap_and_return` tetap memanggil `set_stack_range(resolved_limit, resolved_base)` dan `set_teb_base(ctx.teb().self_pointer)`.
- `k32_enum_process_modules` **hanya** menyusuri `PEB->Ldr->InLoadOrderModuleList` (bukan `builtins().entries()`).
- `get_module_file_name_w` / `module_info_for_handle` / `get_module_handle_by_address` **tidak** mengembalikan sentinel host `0x55...`; hanya mengembalikan modul terpetakan atau builtin yang sudah dipromosikan sebagai PE64 di `< 0x5000_0000_0000` dan tertaut di `PEB->Ldr`.
- `ntdll.dll` memakai DOS stub Wine (`e_lfanew = 0x78`, `"Wine builtin DLL\0"` di `0x40..0x60`) yang identik antara memori (`DllBase`) dan disk `C:\windows\system32\ntdll.dll`.

- [ ] **Step 2: Uji HSR Gate 1× untuk Blok 1+2 di `/tmp/ds_lab`**

Run: Build release di `/tmp/ds_lab` dan jalankan HSR pada prefix bersih `/tmp/lab_hsr_pfx`.
Expected: Lulus sampai `vkQueuePresentKHR frame=#60` + `InitResult` + `LoginResult` (nol `CloseThreadpool*`, nol `AkSoundEngine` crash, nol Boehm GC `SIGSEGV`). *(Jika marker DOS stub `"Wine builtin DLL\0"` memengaruhi HSR dengan 3 flag M3, langsung pisahkan lewat flag CLI dan catat buktinya.)*

- [ ] **Step 3: Terapkan Blok 3, 4, 5, 6 di `/tmp/ds_lab`**

Terapkan secara bertahap:
- **Blok 3:** `VirtualAlloc(NULL, ...)` 64 KiB aligned di `< 0x5000_0000_0000`, RWX PE sections, `ensure_fsgsbase_initialized()` + per-thread SUD NT syscall trap (`0x50`, `0x1C`, `NQSI`, `NtQIP`, `NtRead/WriteVM` via `process_vm_readv/writev`, `NtQuery/SetInformationThread`), `TRAP_TRACE`.
- **Blok 4:** `tools/steam-shim/` → build `steam.exe`, `--use-steam-shim` (one-hop `--block-first-net-req`, strip `--emulate-parent-process`), IPC process registry (real parent PID & remote image path), `C:\windows\system32\catroot\{127d0a1d-4ef2-11d1-8608-00c04fc295ee}\` & materialisasi minimal `ntdll.dll` + core PE64.
- **Blok 5:** `ws2_32` state machine AFD persis `wine-cachyos/server/sock.c:3049–3161` (`ws2_event_select` selalu `nonblocking = true` termasuk saat `(NULL, 0)`; `FIONBIO(0)` gagal `WSAEINVAL` bila `event_mask != 0`), timeout `WSAETIMEDOUT` + `cancel_fd` wakeup, dual name+ordinal, multi-IP DNS, `is_system32_process()` bypass.
- **Blok 6:** `wintrust` minimal-first (`catroot` + `--stub-wintrust` tetap jalan untuk HSR), ANSI SCM wrappers, `FindResourceExW` + `SetProcessAffinityMask` + 12 API resource/compat ANSI (`compat_ansi.rs`).

- [ ] **Step 4: Jalankan HSR Zero-Regression Gate 3×/3× penuh di `/tmp/ds_lab`**

Run: 3× run berturut-turut pada prefix bersih `/tmp/lab_hsr_pfx` dengan 3 flag M3.
Expected: **3/3 LOLOS** (`CreateServiceW("HoYoProtect"`, `ioctl=0x81004000`, `Startup RegisterInputSystem`, `WASAPI`, `frame=#60`, `InitResult`, `LoginResult`, 0 hang, 0 crash proses utama).

---

### Task 3: Diagnosis Empiris & Bukti Layar Login ZZZ v3.4.0 (`-force-d3d11`) dengan Screenshot Asli di `/tmp/ds_lab`

**Files:**
- Sandbox: `/tmp/ds_lab/crates/...`
- Artifact verifikasi sementara: `/tmp/lab_zzz_login.png`, `/tmp/ds_lab_verified_delta.md`

**Interfaces:**
- Consumes: Binary `/tmp/ds_lab/target/release/win64-wayland-runner` lulus HSR 3/3 dari Task 2.
- Produces: Bukti screenshot layar login ZZZ v3.4.0 (`/tmp/lab_zzz_login.png` terverifikasi via `read_file`), bukti HSR 3/3 tetap lulus, dan dokumentasi delta eksak `/tmp/ds_lab_verified_delta.md` (daftar seluruh berkas, simbol, syscall, dan perilaku Wine tambahan yang diperlukan ZZZ sampai layar login).

- [ ] **Step 1: Jalankan ZZZ v3.4.0 (`-force-d3d11`) dengan `--use-steam-shim` di `/tmp/lab_zzz_pfx`**

Run:
```bash
rm -rf /tmp/lab_zzz_pfx && mkdir -p /tmp/lab_zzz_pfx/drive_c/windows/system32
cp -f /tmp/hsr_live/drive_c/windows/system32/{d3d11.dll,dxgi.dll} /tmp/lab_zzz_pfx/drive_c/windows/system32/
env WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
  timeout -k 5 60 /tmp/ds_lab/target/release/win64-wayland-runner run \
  --prefix=/tmp/lab_zzz_pfx --use-steam-shim \
  -- /mnt/SSD_Data/GAME/ZZZ/ZenlessZoneZero.exe -force-d3d11 < /dev/null > /tmp/lab_zzz_r1.log 2>&1 || true
tail -n 60 /tmp/lab_zzz_r1.log
```
Expected: Amati progres nyata (melewati `FindResourceExW`, cek apakah `mhypbase.dll` melompati `HoYoKProtect.sys` seperti di `dolphin-proton` dan catat hambatan eksak pertama).

- [ ] **Step 2: Loop diagnosis empiris berbasis Wine sampai ZZZ v3.4.0 mencapai layar login DX11**

Untuk setiap hambatan yang muncul (missing export, `[NT-SYSCALL-MISS]`, `initDriver Failed`, DXGI/D3D11/WinHTTP/wintrust/UI/crash):
1. Ambil bukti empiris dengan `strace -f`, `--trace-loader`, `--trace-module=<dll>`, crash backtrace, atau `objdump` (sesuai `AGENTS.md` §9).
2. Cocokkan perilaku kontraknya langsung dengan sumber Wine di `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/build/src/wine-cachyos/` (READ-ONLY).
3. Implementasikan perbaikan minimal di `/tmp/ds_lab`, build release, dan uji ulang ZZZ.
4. Setelah setiap perbaikan signifikan, uji ulang **HSR Gate** agar tidak pernah ada regresi HSR.
Ulangi hingga ZZZ v3.4.0 mencetak `vkQueuePresentKHR` berkelanjutan (`frame=#60`+) dan jendela layar login ZZZ tampil di KDE Wayland.

- [ ] **Step 3: Tangkap screenshot asli layar login ZZZ di KDE Wayland dan verifikasi visual via `read_file`**

Run (sementara jendela ZZZ sedang menampilkan layar login):
```bash
env WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
  /usr/bin/spectacle -b -n -o /tmp/lab_zzz_login.png
ls -lh /tmp/lab_zzz_login.png
```
Lalu buka `/tmp/lab_zzz_login.png` dengan `read_file` dan verifikasi secara visual bahwa tampilan layar login ZZZ (logo/UI login/tombol mulai) terlihat jelas (bukan layar hitam/error/blank).

- [ ] **Step 4: Jalankan HSR Zero-Regression Gate 3×/3× final di `/tmp/ds_lab` dan rekam `/tmp/ds_lab_verified_delta.md`**

Run: Jalankan 3× run HSR berturut-turut dengan binary `/tmp/ds_lab` yang sama persis dengan yang menghasilkan `/tmp/lab_zzz_login.png`, lalu simpan `git -C /tmp/ds_lab diff --stat bc998c1` + rincian setiap delta yang teruji ke `/tmp/ds_lab_verified_delta.md`.
Expected: **HSR 3/3 LOLOS** + **ZZZ screenshot layar login terverifikasi visual** + daftar delta lengkap siap di-port ke Fase 2.

---

## FASE 2 — Porting Bersih TDD ke Worktree Baru (`.worktrees/wine-verified-zzz`)

> **Gerbang Masuk Fase 2:** Dilarang memulai Task 4 sebelum Task 3 Step 3 & Step 4 lulus 100%. Setiap task di Fase 2 dijalankan dengan siklus ketat TDD (RED → GREEN), mematuhi seluruh aturan `AGENTS.md`, dan di-commit terpisah di branch `feat/wine-verified-zzz`. **Nol merge ke `main`.**

### Task 4: Buat Worktree Baru `.worktrees/wine-verified-zzz` & Port Blok 1 (`ProcessPeb`, `ProcessParameters`, & `set_stack_range`)

**Files:**
- Create: `docs/superpowers/specs/2026-12-30-wine-verified-zzz-design.md`, `docs/superpowers/plans/2026-12-30-wine-verified-zzz-plan.md`, `crates/linux-host/src/runtime/thread/process_peb.rs`
- Modify: `crates/linux-host/src/runtime/thread/{mod.rs,teb_peb.rs,context.rs,bootstrap.rs,tests_context.rs}`, `crates/linux-host/src/runtime/image_loader.rs`, `crates/linux-host/src/win32/kernel32/ext_env.rs`, `crates/wayland-runner/src/{main.rs,win32/winhttp/transport.rs}`, `crates/executable-runner/src/main.rs`

**Interfaces:**
- Produces:
  - `pub struct ProcessPeb` dengan `ProcessPeb::new(image_base: u64) -> Result<Self, HostError>`, `peb_addr(&self) -> u64`, `ldr_addr(&self) -> u64`, `set_image_base(&self, base: u64)`, `set_process_parameters(&self, image_path: &str, cmdline: &str, cwd: &str, title: &str)`.
  - `pub struct ActiveProcessPebGuard<'a>`, `pub fn active_peb_addr() -> u64`, `pub fn active_peb_image_path_utf16() -> Option<&'static [u16]>`.
  - Invarian `run_child_bootstrap_and_return`: mengisi `set_stack_range(resolved_limit, resolved_base)` dan `set_teb_base(ctx.teb().self_pointer)`.

- [ ] **Step 1: Buat worktree `.worktrees/wine-verified-zzz` dari `bc998c1` dan salin spec + plan**

Run:
```bash
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow worktree add -b feat/wine-verified-zzz \
  /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/.worktrees/wine-verified-zzz bc998c1
```
Salin dokumen spec dan plan ke `docs/superpowers/{specs,plans}/` di dalam worktree baru.

- [ ] **Step 2: Tulis unit test gagal (RED) untuk `ProcessPeb`, `ProcessParameters`, dan Review Focus #4 (`set_stack_range` child thread)**

Tambahkan di `crates/linux-host/src/runtime/thread/tests_context.rs`:
- `process_peb_shared_across_threads_and_populates_dos_process_parameters`: verifikasi 2 `ThreadContext` menunjuk `PEB` identik (`gs:[0x60]`) dan `RTL_USER_PROCESS_PARAMETERS` (`ImagePathName`, `CommandLine`, `CurrentDirectory`, `WindowTitle`) terisi UTF-16LE non-kosong.
- `child_thread_bootstrap_populates_stack_range_and_teb_base`: verifikasi `run_child_bootstrap_and_return` mengisi `stack_limit < stack_base` (keduanya non-nol) dan `teb_base == ctx.teb().self_pointer` pada `ThreadControlBlock`.

- [ ] **Step 3: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host runtime::thread::tests_context:: -- --nocapture`
Expected: FAIL (simbol `ProcessPeb` / test belum lulus).

- [ ] **Step 4: Implementasikan Blok 1 secara bersih (patuh `AGENTS.md`)**

Implementasikan `process_peb.rs` dan wiring di `teb_peb.rs`, `context.rs`, `bootstrap.rs`, `image_loader.rs`, `ext_env.rs`, `wayland-runner`, dan `executable-runner`.

- [ ] **Step 5: Verifikasi test lulus (GREEN) dan commit**

Run: `cargo test -p linux-host runtime::thread::`
Expected: PASS (0 failure).
Commit: `git commit -m "feat(runtime): add shared ProcessPeb, DOS ProcessParameters, and guard child stack_range"`

---

### Task 5: Port Blok 2 — Single Source of Truth `PEB->Ldr`, `pe_synth` (`e_lfanew = 0x78`), & Lazy PE64 Builtins (Tanpa Sentinel Host)

**Files:**
- Create: `crates/windows-runtime/src/core/pe_synth.rs`, `crates/linux-host/src/runtime/thread/ldr_list.rs`, `crates/linux-host/src/win32/export_tables.rs`
- Modify: `crates/windows-runtime/src/core/{mod.rs,module_table.rs}`, `crates/linux-host/src/runtime/thread/{mod.rs,process_peb.rs,tests_context.rs}`, `crates/linux-host/src/runtime/module_loader/{imports.rs,loader.rs,tests.rs}`, `crates/linux-host/src/runtime/image_loader.rs`, `crates/linux-host/src/win32/{pe_export_image.rs,handles.rs,dwrite/mod.rs}`, `crates/linux-host/src/win32/kernel32/{stubs.rs,ext_types.rs,file_ops.rs}`

**Interfaces:**
- Consumes: `ProcessPeb` dari Task 4.
- Produces:
  - `pe_synth::synthesize_pe64_export_image(dll_name: &str, exports: &[PeSynthExport<'_>], include_wine_dos_stub: bool) -> Result<PeSynthImage, PeSynthError>` (`e_lfanew = 0x78`, `"Wine builtin DLL\0"` di `0x40..0x60` bila `include_wine_dos_stub == true`).
  - `LdrListManager` (`0x138`-byte `LdrDataTableEntry64`, `append_module`, `prepend_module`, `unlink_module` tanpa self-loop + `Release` fence, `collect_in_load_order_bases(&self) -> SmallVec<[u64; 64]>`).
  - `ProcessPeb::{append_ldr_module, prepend_ldr_module, unlink_ldr_module, enum_ldr_module_bases}`.
  - `ModuleLoader::{promote_builtin_pe_image, get_module_file_name_w, module_info_for_handle, get_module_handle_by_address}` — **hanya** melayani modul yang benar-benar dipetakan PE64 di `< 0x5000_0000_0000` & tertaut di `PEB->Ldr`.

- [ ] **Step 1: Tulis unit test gagal (RED) termasuk Review Focus #2**

Tambahkan:
- Di `crates/windows-runtime/src/core/pe_synth.rs` (Miri-compatible): `pe_synth_generates_valid_pe64_with_wine_dos_stub_0x78_and_sorted_exports`.
- Di `crates/linux-host/src/runtime/thread/tests_context.rs`: `ldr_list_unlink_preserves_forward_link_for_lockless_walkers`.
- Di `crates/linux-host/src/runtime/module_loader/tests.rs`: `enum_process_modules_and_get_module_file_name_never_leak_host_sentinels` — daftarkan 40+ builtin sentinel, muat hanya `ntdll.dll` + `kernel32.dll` + PE dummy; pastikan `K32EnumProcessModules` **hanya** mengembalikan modul di `PEB->Ldr`, setiap handle `< 0x5000_0000_0000` (nol alamat `0x55...`), dan `GetModuleFileNameW` pada sentinel host yang belum dimuat mengembalikan `0` (gagal).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p windows-runtime pe_synth && cargo test -p linux-host enum_process_modules_and_get_module_file_name_never_leak_host_sentinels`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `pe_synth.rs`, `ldr_list.rs`, `export_tables.rs`, dan Single-Source `PEB->Ldr` di `loader.rs` + `stubs.rs`**

Pastikan `k32_enum_process_modules` menyusuri `PEB->Ldr` (persis Wine `kernelbase/debug.c:1182`), `pe_export_image.rs` memetakan di guest VA `< 0x5000_0000_0000`, dan `handles.rs` tetap menjaga slot `0x32` `dwrite.dll` untuk tes `handles.rs`.

- [ ] **Step 4: Verifikasi unit test, Miri `windows-runtime`, dan HSR Gate 1×**

Run:
```bash
cargo test -p windows-runtime pe_synth
cargo +nightly miri test -p windows-runtime pe_synth
cargo test -p linux-host runtime::module_loader:: runtime::thread:: win32::handles::
```
Expected: Seluruh unit test & Miri PASS (0 UB, 0 leak). Lalu jalankan 1× build release & HSR Gate di `/tmp/lab_hsr_pfx` → PASS (`frame=#60`, `LoginResult`, nol `CloseThreadpool*`).

- [ ] **Step 5: Commit**

Commit: `git commit -m "feat(loader): enforce single-source PEB->Ldr with Miri-verified PE64 builtins and zero host sentinel leaks"`

---

### Task 6: Port Blok 3 — Guest VA Arena (`< 0x5000_0000_0000`), `VirtualAlloc` 64 KiB, RWX Sections, SUD NT Syscall Trap, & Core NT APIs

**Files:**
- Create: `crates/linux-host/src/runtime/guest_va.rs`, `crates/linux-host/src/platform/nt_syscall_trap.rs`, `crates/windows-runtime/src/core/smbios.rs`, `crates/linux-host/src/win32/ntdll/{system_info.rs,process_info.rs,file_section.rs,registry.rs}`
- Modify: `crates/linux-host/src/runtime/{mod.rs,process_manager.rs,thread/manager.rs,thread/teb_peb.rs,thread/bootstrap.rs,module_loader/imports.rs,module_loader/mod.rs}`, `crates/linux-host/src/platform/{mod.rs,crash_handler.rs,syscall/mem.rs,syscall/proc.rs}`, `crates/linux-host/src/win32/kernel32/{memory.rs,tests/core_api.rs}`, `crates/linux-host/src/win32/ntdll/{mod.rs,zw_stubs.rs}`, `crates/windows-runtime/src/core/{mod.rs,handle_table.rs}`

**Interfaces:**
- Consumes: `ProcessPeb` & `PEB->Ldr` dari Task 4–5.
- Produces:
  - `guest_va::mmap_guest_va_aligned_64k(len: NonZeroUsize, prot: i32) -> Option<NonNull<u8>>` (`addr % 0x1_0000 == 0` dan `addr + len <= 0x5000_0000_0000`).
  - `teb_peb::ensure_fsgsbase_initialized()` + `nt_syscall_trap::install_nt_syscall_trap_for_current_thread(selector: *mut u8)`.
  - `sys_process_vm_readv_self` / `sys_process_vm_writev_self` (syscalls 310/311, zero `SIGSEGV`).
  - `NtQuerySystemInformation` (0/1/2/3/5/11/35/76/103), `NtQueryInformationProcess` (0/7/27/30/31/43), `NtProtectVirtualMemory` (`0x50`), `NtSetInformationProcess` (`0x1C`), `NtRead/WriteVirtualMemory`, `NtQuery/SetInformationThread` (17), serta `NtQueryObject`/NT Registry/File/Section sesuai daftar terverifikasi Fase 1.

- [ ] **Step 1: Tulis unit test gagal (RED) termasuk Review Focus #3**

Tambahkan:
- `virtual_alloc_null_returns_64k_aligned_below_guest_va_limit` di `crates/linux-host/src/win32/kernel32/tests/core_api.rs`: alokasi berulang ukuran `0x1000`, `0x3000`, `0x1_2000` → setiap alamat non-null, `% 0x1_0000 == 0`, dan `< 0x5000_0000_0000`.
- `ntdll_read_write_vm_handles_unmapped_and_overflow_and_qip_rejects_invalid_handle`: `NtReadVirtualMemory` pada alamat unmapped mengembalikan `STATUS_ACCESS_VIOLATION` tanpa `SIGSEGV`, overflow `checked_add` ditolak, dan `NtQIP(0/27/43)` pada handle invalid mengembalikan `STATUS_INVALID_HANDLE`.
- `nqsi_76_returns_valid_smbios_and_nqsi_5_lists_process`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host virtual_alloc_null_returns_64k_aligned_below_guest_va_limit`
Expected: FAIL.

- [ ] **Step 3: Implementasikan Blok 3 secara bersih dari temuan teruji Fase 1**

Pastikan `ensure_fsgsbase_initialized()` dipanggil sebelum instalasi SUD, `TRAP_TRACE` di-clear pada `crash_handler.rs`, dan hanya SSN yang benar-benar ter-wire yang didaftarkan di `nt_syscall_trap.rs`.

- [ ] **Step 4: Verifikasi test lulus (GREEN) + Miri `windows-runtime` dan commit**

Run:
```bash
cargo test -p windows-runtime smbios
cargo +nightly miri test -p windows-runtime smbios
cargo test -p linux-host win32::kernel32::tests::core_api:: win32::ntdll::
```
Expected: PASS (0 failure, 0 UB).
Commit: `git commit -m "feat(memory,ntdll): add 64KiB guest VA arena, per-thread SUD syscall trap, and core NT info APIs"`

---

### Task 7: Port Blok 4 — Clean-Room `steam.exe` Shim, Cross-Process IPC Registry, CLI Matrix, & Prefix Materializer

**Files:**
- Create: `tools/steam-shim/{main.rs,kernel32.def,build.sh}`, `crates/linux-host/src/ipc/process_registry.rs`, `crates/linux-host/src/platform/prefix_materializer.rs`
- Modify: `crates/linux-host/src/{ipc/mod.rs,platform/mod.rs,platform/filesystem.rs,runtime/image_loader.rs,runtime/process_manager.rs,win32/kernel32/ext_path.rs,win32/ntdll/process_info.rs}`, `crates/wayland-runner/src/{cli.rs,main.rs,backend/process/spawner.rs}`, `crates/windows-runtime/src/core/compat_config.rs`

**Interfaces:**
- Consumes: `ProcessPeb` (Task 4), `pe_synth` (Task 5), `NtQIP(0/27/43)` (Task 6).
- Produces:
  - Binary clean-room `tools/steam-shim/build/steam.exe` (via `build.sh`).
  - `process_registry::{register_current_process, lookup_process_record}` untuk parent PID nyata & remote DOS image path.
  - `prefix_materializer::{ensure_prefix_catroot, materialize_builtin_pe_on_disk}` (atomik temp+rename, hanya berkas yang terbukti dibaca dari disk).
  - `cli::build_steam_shim_launch_plan(...)` & `spawner::set_one_hop_child_args(...)`.

- [ ] **Step 1: Tulis unit test gagal (RED) termasuk Review Focus #5**

Tambahkan di `crates/wayland-runner/src/cli.rs` & `crates/linux-host/src/ipc/process_registry.rs`:
- `steam_shim_plan_forwards_block_first_net_one_hop_and_strips_emulate_parent`: verifikasi `--use-steam-shim` + `--block-first-net-req` + `--emulate-parent-process=steam.exe` menghasilkan `one_hop_child_args` berisi `--block-first-net-req`, `forwarded_flags` tanpa `--emulate-parent-process` dan tanpa `--block-first-net-req`.
- `process_registry_roundtrip_records_real_parent_pid_and_dos_image_path`.
- `prefix_materializer_writes_ntdll_with_wine_dos_stub_0x78_and_creates_catroot`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner cli::tests:: && cargo test -p linux-host ipc::process_registry::`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `tools/steam-shim/`, `process_registry.rs`, `prefix_materializer.rs`, dan CLI/spawner wiring**

Pastikan staging `steam.exe` dan `ntdll.dll` bersifat atomik (tulis file sementara + rename). Bangun `tools/steam-shim/build/steam.exe` lewat `tools/steam-shim/build.sh`.

- [ ] **Step 4: Verifikasi test lulus (GREEN) dan commit**

Run: `cargo test -p wayland-runner cli::tests:: && cargo test -p linux-host ipc::process_registry:: platform::prefix_materializer::`
Expected: PASS.
Commit: `git commit -m "feat(launcher,prefix): add clean-room steam.exe shim, IPC parent registry, and minimal system32/catroot materializer"`

---

### Task 8: Port Blok 5 — Wine AFD Socket State Machine (`ws2_32`)

**Files:**
- Modify: `crates/linux-host/src/win32/ws2_32/{mod.rs,socket.rs,events.rs,reactor.rs,dns.rs,tests.rs}`, `crates/linux-host/src/win32/export_tables.rs`

**Interfaces:**
- Consumes: `active_peb_image_path_utf16` (Task 4).
- Produces:
  - `pub fn is_system32_process() -> bool` (dipakai oleh `ws2_32` & `wintrust`).
  - Kontrak `ws2_event_select` + `ws2_ioctlsocket(FIONBIO)` 100% sesuai `wine-cachyos/server/sock.c:3049–3161`.
  - Blocking timeout (`WSAETIMEDOUT = 10060`) & `closesocket()` wakeup (`WSAEINTR = 10004`) via `(fd, cancel_fd)` `sys_poll`, dual name+ordinal exports, `MSG_*`/`IPPROTO_TCP`/`SO_LINGER`/`IPV6_V6ONLY` mapping, multi-IP DNS.

- [ ] **Step 1: Tulis unit test gagal (RED) termasuk Review Focus #1**

Tambahkan di `crates/linux-host/src/win32/ws2_32/tests.rs`:
- `wsa_event_select_clear_preserves_nonblocking_and_fionbio_zero_requires_zero_mask`:
  1. Buat pasangan TCP loopback.
  2. Panggil `WSAEventSelect(client, h_ev, FD_READ)` → `recv(client)` saat kosong harus langsung kembali `-1` dengan `WSAGetLastError() == WSAEWOULDBLOCK (10035)`.
  3. Panggil `ioctlsocket(client, FIONBIO, &0)` saat `event_mask != 0` → harus gagal `-1` dengan `WSAEINVAL (10022)`.
  4. Panggil `WSAEventSelect(client, 0, 0)` → `recv(client)` saat kosong **masih harus** langsung kembali `-1` dengan `WSAEWOULDBLOCK (10035)` (TIDAK hang di `poll(..., -1)`!).
  5. Panggil `ioctlsocket(client, FIONBIO, &0)` setelah `event_mask == 0` → harus sukses `0` dan mengembalikan socket ke mode blocking (terbukti dengan `SO_RCVTIMEO = 50ms` mengembalikan `WSAETIMEDOUT (10060)`).
- `ws2_recv_blocking_wakes_with_wsaeintr_on_cross_thread_closesocket`.
- `ws2_select_ignores_reused_os_fd_not_in_socket_table`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host win32::ws2_32::tests::wsa_event_select_clear_preserves_nonblocking`
Expected: FAIL.

- [ ] **Step 3: Implementasikan state machine socket Wine AFD di `ws2_32/{mod,socket,events,reactor,dns}.rs`**

Kunci utama di `events.rs` (`ws2_event_select`): **selalu** set `nonblocking = true` (jangan pernah set `false` ketika `event_handle == 0 && network_events == 0`); simpan `event_mask` di `SocketMeta` agar `ws2_ioctlsocket(FIONBIO, 0)` mengembalikan `WSAEINVAL` saat `event_mask != 0`.

- [ ] **Step 4: Verifikasi unit test, `e2e_process_ipc_net`, dan HSR Gate 1×**

Run: `cargo test -p linux-host win32::ws2_32:: && cargo test -p executable-runner --test e2e_process_ipc_net`
Expected: PASS.
Commit: `git commit -m "feat(ws2_32): match Wine AFD WSAEventSelect/FIONBIO state machine, poll timeouts, and ordinal exports"`

---

### Task 9: Port Blok 6 & Seluruh Delta Empiris ZZZ Terverifikasi Fase 1

**Files:**
- Create: `crates/linux-host/src/win32/kernel32/compat_ansi.rs` (+ hanya berkas tambahan yang tercatat di `/tmp/ds_lab_verified_delta.md`)
- Modify: `crates/linux-host/src/win32/crypt32/wintrust.rs`, `crates/linux-host/src/win32/advapi32/{scm.rs,registry_api.rs,tests_scm.rs}`, `crates/linux-host/src/win32/kernel32/{mod.rs,sys_misc.rs}`, `crates/windows-runtime/src/symbols/catalog_system_compat.rs` (+ berkas tambahan sesuai `/tmp/ds_lab_verified_delta.md`)

**Interfaces:**
- Consumes: `is_system32_process()` (Task 8), `catroot` (Task 7), dan daftar eksak `/tmp/ds_lab_verified_delta.md` (Task 3).
- Produces:
  - `wintrust.rs` (minimal-first + `--stub-wintrust` bypass via `is_system32_process()`; Authenticode penuh hanya bila tercatat wajib di `/tmp/ds_lab_verified_delta.md`).
  - ANSI SCM (`OpenSCManagerA`, `CreateServiceA`, `OpenServiceA`, `StartServiceA`, `ChangeServiceConfigA`, `QueryServiceConfigW`).
  - `FindResourceExW`, `SetProcessAffinityMask`, dan 12 API `compat_ansi.rs` + seluruh delta teruji ZZZ dari Fase 1.

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `wintrust`, ANSI SCM, `FindResourceExW`/compat ANSI, dan setiap delta Fase 1**

Tambahkan test terarah di `crates/linux-host/src/win32/crypt32/tests.rs`, `crates/linux-host/src/win32/advapi32/tests_scm.rs`, dan `crates/linux-host/src/win32/kernel32/tests/` yang mengunci setiap kontrak baru dari `/tmp/ds_lab_verified_delta.md`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host win32::crypt32:: win32::advapi32::tests_scm:: win32::kernel32::`
Expected: FAIL pada test baru.

- [ ] **Step 3: Implementasikan Blok 6 & delta Fase 1 secara bersih sesuai `AGENTS.md`**

Pastikan nol kode spekulatif — setiap simbol & cabang kode harus terpetakan 1-ke-1 ke temuan teruji Fase 1.

- [ ] **Step 4: Verifikasi test lulus (GREEN) dan commit**

Run: `cargo test -p linux-host win32::crypt32:: win32::advapi32:: win32::kernel32:: && cargo test -p windows-runtime`
Expected: PASS.
Commit: `git commit -m "feat(wintrust,advapi32,kernel32): add Wine-verified catroot, ANSI SCM, FindResourceExW, and ZZZ runtime APIs"`

---

### Task 10: Audit Penuh `AGENTS.md`, Cleanup `/tmp/ds_lab`, & Verifikasi Akhir Dual Gate (HSR 3×/3× + Screenshot Layar Login ZZZ)

**Files:**
- Verification only across `.worktrees/wine-verified-zzz`
- Artifact akhir: `/home/budicuy/.gemini/antigravity/brain/8fa41fe6-7b41-400b-910e-018ecabb6ac8/zzz_login_verified.png`

**Interfaces:**
- Consumes: Seluruh commit Task 4–9 di `.worktrees/wine-verified-zzz`.
- Produces: Laporan bukti 100% (clippy, Miri, unit/e2e tests, HSR 3×/3×, screenshot layar login ZZZ diverifikasi via `read_file`, integritas `main` & `/tmp/hsr_live/user_registry.bin`).

- [ ] **Step 1: Jalankan `clippy`, Miri, dan seluruh test suite di `.worktrees/wine-verified-zzz`**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/.worktrees/wine-verified-zzz
cargo clippy --workspace --all-targets -- -D warnings
cargo +nightly miri test -p portable-executable
cargo +nightly miri test -p windows-runtime
cargo test -p portable-executable -p windows-runtime -p linux-host -p executable-runner
cargo test -p wayland-runner -- --test-threads=1
```
Expected: Seluruh perintah exit `0` (0 warning, 0 UB, 0 leak, 0 test failure).

- [ ] **Step 2: Audit kepatuhan `AGENTS.md` pada seluruh diff `bc998c1..HEAD`**

Run: Cek header baris 1, nol `#[allow(` baru, nol `.unwrap()`/`.expect()` baru di kode produksi 4 crate inti, batas panjang file (`<= 1000` prod / `<= 1200` total), dan seluruh `unsafe` memiliki `// SAFETY:`.
Expected: 0 pelanggaran.

- [ ] **Step 3: Hapus sandbox sementara `/tmp/ds_lab` dan bersihkan worktree metadata**

Run:
```bash
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow worktree remove --force /tmp/ds_lab
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow worktree prune
```
Expected: `/tmp/ds_lab` terhapus bersih; hanya worktree valid yang tersisa.

- [ ] **Step 4: Build release binary dari `.worktrees/wine-verified-zzz` dan jalankan HSR Zero-Regression Gate 3×/3×**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/.worktrees/wine-verified-zzz
cargo build --release --bin win64-wayland-runner
for run in 1 2 3; do
  rm -rf "/tmp/final_hsr_pfx_$run" && mkdir -p "/tmp/final_hsr_pfx_$run/drive_c/windows/system32"
  cp -f /tmp/hsr_live/drive_c/windows/system32/{d3d11.dll,dxgi.dll} "/tmp/final_hsr_pfx_$run/drive_c/windows/system32/"
  env WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
    timeout -k 3 30 ./target/release/win64-wayland-runner run \
    --prefix="/tmp/final_hsr_pfx_$run" --emulate-parent-process=steam.exe \
    --block-first-net-req --stub-wintrust \
    -- /mnt/SSD_Data/GAME/HSR/StarRail.exe < /dev/null > "/tmp/final_hsr_$run.log" 2>&1 || true
  echo "=== FINAL HSR RUN $run ==="
  grep -E "CreateServiceW\(\"HoYoProtect\"|ioctl=0x81004000|Startup RegisterInputSystem|WASAPI|frame=#60|InitResult|LoginResult" "/tmp/final_hsr_$run.log"
done
```
Expected: **3/3 LOLOS** seluruh sinyal tanpa crash proses utama maupun hang.

- [ ] **Step 5: Jalankan ZZZ v3.4.0 (`-force-d3d11`) dari binary release `.worktrees/wine-verified-zzz` dan tangkap bukti screenshot layar login asli**

Run:
```bash
rm -rf /tmp/final_zzz_pfx && mkdir -p /tmp/final_zzz_pfx/drive_c/windows/system32
cp -f /tmp/hsr_live/drive_c/windows/system32/{d3d11.dll,dxgi.dll} /tmp/final_zzz_pfx/drive_c/windows/system32/
```
Luncurkan `ZenlessZoneZero.exe -force-d3d11` dengan `--use-steam-shim` dari `.worktrees/wine-verified-zzz/target/release/win64-wayland-runner` (alihkan `< /dev/null`), tunggu `vkQueuePresentKHR` stabil dan layar login ZZZ tampil di KDE Wayland, lalu tangkap dengan:
```bash
env WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
  /usr/bin/spectacle -b -n -o /home/budicuy/.gemini/antigravity/brain/8fa41fe6-7b41-400b-910e-018ecabb6ac8/zzz_login_verified.png
```
Verifikasi visual screenshot dengan `read_file` bahwa layar login ZZZ v3.4.0 tampil penuh dan jelas, lalu matikan proses ZZZ secara bersih.

- [ ] **Step 6: Verifikasi integritas akhir `main` & `/tmp/hsr_live/user_registry.bin`**

Run:
```bash
sha256sum /tmp/hsr_live/user_registry.bin
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow rev-parse --short HEAD
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow status -s
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/.worktrees/wine-verified-zzz log --oneline bc998c1..HEAD
```
Expected: SHA-256 cocok `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`, `main` tetap di `bc998c1` tanpa modifikasi (nol merge ke `main`), dan seluruh commit di `feat/wine-verified-zzz` bersih.
