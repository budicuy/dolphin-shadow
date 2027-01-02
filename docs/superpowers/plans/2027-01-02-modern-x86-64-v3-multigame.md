# Wave 4: Target Modern `x86-64-v3`, Kompatibilitas NVIDIA/AMD/Intel & Distro Modern, serta Arsitektur Modular Multi-Game — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengaktifkan target kompilasi modern `x86-64-v3` di seluruh workspace & packaging rilis (tetap lulus Miri), memverifikasi deteksi CPU `x86-64-v3`/`FSGSBASE` (`AT_HWCAP2`) dan GPU NVIDIA/AMD RADV/Intel ANV + `VK_EXT_graphics_pipeline_library` di `doctor`, memperbaiki filter format surface Vulkan (#15) serta dispatch per-`VkInstance` (#18), memecah 5 modul besar agar 0 file produksi melampaui 1.000 baris, dan menambahkan `env = KEY=VALUE` deklaratif + template/panduan onboarding game baru.

**Architecture:** Eksekusi berjalan berurutan dari lapisan build & logika `#![no_std]` (`windows-runtime`, `linux-host`) ke adapter `wayland-runner` (`backend/vulkan/`, `doctor.rs`, `profile.rs`, `cli/`, `launch_env.rs`), lalu pemecahan 3 modul oversized (`export_tables/`, `ws2_32/abi.rs`, `wayland/display_pump.rs`) dan dokumentasi onboarding game baru. Seluruh aturan `AGENTS.md` (nol `#[allow]`, nol `.unwrap()`/`.expect()`, `#![no_std]` 4 crate inti, Miri 0 UB, batas ukuran file, dan invarian senyap Wave 1) dijaga pada setiap commit.

**Tech Stack:** Rust 2024 (`-C target-cpu=x86-64-v3` via `.cargo/config.toml`), `smallvec 1.16` (tanpa `const_generics`: panjang array standar `8`/`16`/`32`/`64`/`128`), `portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `wayland-runner`, Vulkan 1.2/1.3 ABI, `cargo clippy`, `cargo +nightly miri test`, `scripts/package-release.sh`, `.github/workflows/ci-release.yml`.

**Spec:** `docs/superpowers/specs/2027-01-02-modern-x86-64-v3-multigame-design.md`

**Working Branch / Worktree:** `.worktrees/wave-4` (`feat/wave-4-modern-x86-64-v3-multigame`, bercabang dari `feat/wave-3-unsafe-reduction-memory-opt @ 32829e3`).

## Global Constraints

- Header wajib baris 1 pada setiap file `.rs`: `// Copyright (c) budicuy by dolphin developer 2026`.
- Lint ketat tanpa pengecualian: zero `#[allow(...)]`, zero `#![allow(...)]`, zero `.unwrap()`, zero `.expect()`, `warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`.
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib `#![no_std]` pada target non-test; `portable-executable` dan `windows-runtime` wajib tetap **0 `unsafe`** dan lulus `cargo +nightly miri test` dengan `.cargo/config.toml` (`-C target-cpu=x86-64-v3`) aktif.
- `.cargo/config.toml` **TIDAK** boleh mencantumkan linker lokal (`mold`/`clang`) maupun profil LTO/strip (LTO/strip milik Wave 5) agar portabel di semua mesin & GitHub Actions CI.
- **TIDAK** mengasumsikan `FSGSBASE` selalu aktif pada `x86-64-v3` (AMD Ryzen Zen 2 adalah `x86-64-v3` tanpa `FSGSBASE`): probe runtime `AT_HWCAP2 & HWCAP2_FSGSBASE` di `teb_peb.rs` tetap wajib dipertahankan penuh.
- **TIDAK** menulis intrinsik SIMD AVX2 `unsafe` manual (`core::arch::x86_64::_mm256_*`).
- **TIDAK** memunculkan label historis (`wave*`, `m1..m9`, `phase*`, `round*`) maupun nama judul game tertentu di dalam `crates/` (konfigurasi spesifik game hanya di `profiles/*.conf` dan `docs/`).
- Batas ukuran file: soft target `<= 600` baris, hard cap `<= 1.000` baris produksi non-test dan `<= 1.200` baris total untuk seluruh file non-generated di `crates/` (satu-satunya pengecualian adalah `//! @generated` pada `backend/vulkan/thunks.rs`).
- Setiap struct ABI Vulkan/Win32 `#[repr(C)]` wajib memakai tipe fixed-width dan compile-time `size_of!`/`align_of!`/`offset_of!` asserts.
- Prefix nyata `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` dan shader cache GPU milik user dilarang dihapus; semua pengujian live memakai prefix sementara `/tmp/wave4_*` dan dibersihkan kembali.

## Review Focus

1. **False-positive/false-negative parser flag `/proc/cpuinfo` (`hw_topology.rs`):** `/proc/cpuinfo` Linux tidak mencantumkan `osxsave` (dihapus sejak Linux 4.6), CPU Intel melaporkan `abm` sedangkan AMD melaporkan `lzcnt`, dan nama flag bisa saling memuat substring (`avx2` vs `avx2_fake`, `pni` vs token lain). Pencocokan wajib per-token eksak (`split_whitespace().any(|t| t == flag)`) pada baris `flags` pertama (atau string flag tunggal), tidak mensyaratkan `osxsave`, dan menerima `abm || lzcnt` — **dipaku di Task 2**.
2. **Daur ulang handle `vkDestroyInstance` & mutex safety pada dispatch Vulkan (`backend/vulkan/{dispatch.rs, bridge.rs, surface_formats.rs}`):** Bila game membuat `VkInstance` probe lalu memanggil `vkDestroyInstance(inst1)` dan membuat `inst2` (yang sering mendapat alamat handle sama dari loader), entri `phys_to_instance` milik `inst1` wajib terhapus sebelum host `vkDestroyInstance` dipanggil tanpa memegang `Mutex` melintasi FFI host; `vkDestroyInstance(0, ...)` wajib aman sebagai no-op, dan `inst2` tidak boleh terdampak — **dipaku di Task 3**.
3. **Probe GPU Vulkan < 1.2, rasterizer CPU (`llvmpipe`), & driver tanpa `VK_EXT_graphics_pipeline_library` (`gpu_select.rs`, `doctor.rs`):** GPU Vulkan 1.1 tidak boleh diteruskan ke `vkGetPhysicalDeviceProperties2` dengan rantai `VkPhysicalDeviceDriverProperties`; GPU `llvmpipe` atau GPU Vulkan >= 1.3 tanpa GPL wajib menghasilkan `CheckSeverity::Warn` beserta hint yang tepat tanpa panic — **dipaku di Task 4**.
4. **Upaya bypass denylist `env =` di `profiles/*.conf` & nilai yang memuat `=` (`profile.rs`, `launch_env.rs`):** Key terlarang dengan variasi huruf kecil/besar (`ld_preload`, `DEBUG_INFO`, `dxvk_log_level`, `vkd3d_debug`, `WIN64_PREFIX`), key tidak valid (`BAD-KEY`, kosong), atau baris tanpa `=` wajib ditolak pada saat parse (`Err` dengan nomor baris) sekaligus disaring ulang di `launch_env.rs`; sebaliknya nilai sah yang mengandung `=` (mis. `env = DXVK_CONFIG=d3d11.maxFrameLatency=1`) wajib utuh — **dipaku di Task 5 & Task 6**.
5. **Prioritas env pada mode `FlatLegacy` maupun `ThinPrefix` (`launch_env.rs`, `main.rs`):** Menjalankan `.exe` mandiri tanpa `--prefix` (`FlatLegacy`) tetap menerapkan `ProfileConfig.env` dan default cache shader NVIDIA/Mesa (tidak lagi terjebak di cabang `ThinPrefix`), urutan prioritas ketat `shell > Wave 1 debug > ProfileConfig.env > default hardware` terjaga, dan `apply_launch_env()` dipanggil secara ketat single-thread setelah `debug::init_from_env()` dan sebelum `PeerServerGuard::start()` — **dipaku di Task 6**.

---

## File Structure Map

| File | Action | Responsibility |
|---|---|---|
| `.cargo/config.toml` | Create | Menetapkan `rustflags = ["-C", "target-cpu=x86-64-v3"]` untuk `x86_64-unknown-linux-gnu` (tanpa linker lokal) |
| `scripts/package-release.sh` | Modify | Arsip `dolphin-shadow-<ver>-linux-x86_64-v3.tar.zst`, `CPU_TARGET=x86-64-v3` di `version`, dukung override `RUNTIME_DIR` |
| `.github/workflows/ci-release.yml` | Modify | Perbarui nama job/artifact `linux-x86_64-v3`, cek `CPU_TARGET=x86-64-v3` & seluruh 10 PE DLL `lib/wine-runtime/*.dll` |
| `crates/windows-runtime/src/core/hw_topology.rs` | Modify | Tambah `CpuIsaProfile` & `evaluate_x86_64_v3_flags` (`#![no_std]`, Miri-clean) |
| `crates/windows-runtime/src/core/gpu_select.rs` | Modify | Tambah `GpuDriverId` (`from_vk_driver_id`, `label`) untuk RADV/AMDVLK/NVIDIA/NVK/ANV/llvmpipe |
| `crates/windows-runtime/src/core/distro_info.rs` | Modify | Tambah `DoctorHintTopic::{CpuIsaV3, VulkanGpl}` & hint distro modern |
| `crates/linux-host/src/runtime/thread/teb_peb.rs` & `platform/hw_info.rs` | Modify | Ekspor `host_fsgsbase_enabled() -> bool` berbasis `AT_HWCAP2 & HWCAP2_FSGSBASE` |
| `crates/linux-host/src/platform/prefix_materializer.rs` & `wayland-runner/src/win32/gdi32/canvas_font.rs` | Modify | Lengkapi fallback path font Fedora (`google-noto`/`liberation-sans`/`dejavu-sans-fonts`) & NixOS (`/run/current-system/sw/share/X11/fonts`) |
| `crates/wayland-runner/src/backend/vulkan/dispatch.rs` | Create | `InstanceDispatchTable` (`by_instance`, `phys_to_instance`, `fallback_procs`) + unit test isolasi & eviksi |
| `crates/wayland-runner/src/backend/vulkan/{mod.rs, bridge.rs, surface_formats.rs, tests.rs}` | Modify | Helper `vk_instance_proc<F>`, dispatch per-`VkInstance` + intercept `vkDestroyInstance`, gate `filter_sdr_a2b10g10r10` pada `DXVK_HUD` |
| `crates/wayland-runner/src/backend/vulkan/gpu_select.rs` | Modify | ABI `VkPhysicalDeviceProperties2`/`VkPhysicalDeviceDriverProperties`, query `GpuDriverId` & `VK_EXT_graphics_pipeline_library` |
| `crates/wayland-runner/src/graphics_sync.rs` & `doctor.rs` | Modify | Ekspor daftar 4+2+10 DLL `pub(crate)`; tambah `cpu-isa` (`x86-64-v3` + `fsgsbase`), laporan ICD/GPL, & cek penuh 16 DLL |
| `crates/wayland-runner/src/profile.rs` | Modify | Tambah `env: Vec<(String, String)>`, `is_forbidden_profile_env_key`, perluas `profile_repo_shipped_conf_files_parse_cleanly` |
| `crates/wayland-runner/src/cli/{mod.rs, args.rs, prefix_env.rs, tests.rs}` | Create (replace `cli.rs`) | Pecah `cli.rs` (1.114 baris) menjadi 4 modul terfokus |
| `crates/wayland-runner/src/launch_env.rs` & `main.rs` | Create / Modify | Ekstrak resolusi profil/compat & konfigurasi env (`shell > debug > profile > hardware`) untuk `ThinPrefix` & `FlatLegacy` |
| `crates/linux-host/src/win32/export_tables/{mod.rs, ntdll_ws2.rs, win32_tables.rs}` | Create (replace `export_tables.rs`) | Pecah `export_tables.rs` (1.003 baris) ke sub-modul <= 600 baris |
| `crates/linux-host/src/win32/ws2_32/{mod.rs, abi.rs}` | Modify / Create | Ekstrak konstanta/layout ABI & helper alamat Winsock agar `ws2_32/mod.rs` (1.061 baris) turun <= 600 baris |
| `crates/wayland-runner/src/backend/wayland/{mod.rs, pointer_constraints.rs, display_pump.rs, tests.rs}` | Modify / Create | Ekstrak clipboard/display-pump/Drop agar `pointer_constraints.rs` (1.017 baris) turun <= 550 baris |
| `profiles/TEMPLATE.conf.example`, `docs/adding-a-new-game.md`, `AGENTS.md` | Create / Modify | Template profil deklaratif, panduan 5 langkah tambah game baru, & pembaruan peta direktori §10 |

---

### Task 1: Target Build `x86-64-v3`, Packaging Tarball, & CI Workflow

**Files:**
- Create: `.cargo/config.toml`
- Modify: `scripts/package-release.sh`
- Modify: `.github/workflows/ci-release.yml`

**Interfaces:**
- Consumes: `versions.env`, `Cargo.toml`
- Produces:
  - `.cargo/config.toml` menetapkan `-C target-cpu=x86-64-v3` untuk `x86_64-unknown-linux-gnu`
  - `scripts/package-release.sh` menghasilkan `dolphin-shadow-${RELEASE_VERSION}-linux-x86_64-v3.tar.zst`, mendukung `RUNTIME_DIR="${RUNTIME_DIR:-${REPO_ROOT}/build/runtime-dlls}"`, dan menulis `CPU_TARGET=x86-64-v3` ke `${STAGE}/version`
  - `.github/workflows/ci-release.yml` memverifikasi `CPU_TARGET=x86-64-v3` dan seluruh 10 DLL `lib/wine-runtime/*.dll`

- [ ] **Step 1: Buat `.cargo/config.toml` dengan target `x86-64-v3` murni (tanpa linker lokal)**

Tulis tepat:
```toml
[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "target-cpu=x86-64-v3"]
```

- [ ] **Step 2: Perbarui `scripts/package-release.sh` & `.github/workflows/ci-release.yml`**

1. Di `scripts/package-release.sh`:
   - Ubah `RUNTIME_DIR="${REPO_ROOT}/build/runtime-dlls"` menjadi `RUNTIME_DIR="${RUNTIME_DIR:-${REPO_ROOT}/build/runtime-dlls}"` (default tetap identik, memudahkan verifikasi dari worktree).
   - Ubah `PKG_NAME="dolphin-shadow-${RELEASE_VERSION}-linux-x86_64"` menjadi `PKG_NAME="dolphin-shadow-${RELEASE_VERSION}-linux-x86_64-v3"`.
   - Tambahkan baris `CPU_TARGET=x86-64-v3` di dalam blok `cat > "${STAGE}/version" <<EOF`.
2. Di `.github/workflows/ci-release.yml` (job `package-release`):
   - Perbarui `name: Package Tarball (linux-x86_64-v3)` dan artifact `name: dolphin-shadow-linux-x86_64-v3`.
   - Pada step `Verify tarball checksum, debuginfo policy, and contents`, tambahkan pemeriksaan:
     - `grep -q "^CPU_TARGET=x86-64-v3$" "${PKG_DIR}/version"`
     - Loop `for dll in vcruntime140.dll vcruntime140_1.dll msvcp140.dll msvcp140_1.dll msvcp140_2.dll concrt140.dll xaudio2_9.dll comctl32.dll riched20.dll msftedit.dll; do test -s "${PKG_DIR}/lib/wine-runtime/${dll}"; done`

- [ ] **Step 3: Verifikasi build `x86-64-v3`, Clippy, Miri, dan sintaks shell**

Run:
```bash
bash -n scripts/package-release.sh && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: `bash -n` exit 0, Clippy 0 warning, Miri 100% PASS (0 UB, 0 leak) di bawah `-C target-cpu=x86-64-v3`.

- [ ] **Step 4: Commit**

```bash
git add .cargo/config.toml scripts/package-release.sh .github/workflows/ci-release.yml
git commit -m "build(target): enable x86-64-v3 target-cpu and update release packaging and CI checks"
```

---

### Task 2: Deteksi CPU ISA `x86-64-v3`, `FSGSBASE` (`AT_HWCAP2`), & Pemetaan `GpuDriverId`

**Files:**
- Modify: `crates/windows-runtime/src/core/hw_topology.rs`
- Modify: `crates/windows-runtime/src/core/gpu_select.rs`
- Modify: `crates/linux-host/src/runtime/thread/teb_peb.rs`
- Modify: `crates/linux-host/src/platform/hw_info.rs`

**Interfaces:**
- Consumes: `smallvec::SmallVec`, `teb_peb::{ensure_fsgsbase_initialized, FSGSBASE_STATE}`
- Produces:
  - `windows_runtime::core::hw_topology::CpuIsaProfile { pub x86_64_v3: bool, pub missing_v3_flags: SmallVec<[&'static str; 16]> }`
  - `windows_runtime::core::hw_topology::evaluate_x86_64_v3_flags(cpuinfo_text: &str) -> CpuIsaProfile`
  - `windows_runtime::core::gpu_select::GpuDriverId` (`AmdProprietary`, `AmdOpenSource`, `MesaRadv`, `NvidiaProprietary`, `IntelOpenSourceMesa`, `MesaLlvmpipe`, `MesaNvk`, `Other(u32)`) dengan `from_vk_driver_id(id: u32) -> Self` dan `label(&self) -> &'static str`
  - `linux_host::platform::hw_info::host_fsgsbase_enabled() -> bool`

- [ ] **Step 1: Tulis 3 unit test gagal (RED) untuk Review Focus #1, `GpuDriverId`, dan `host_fsgsbase_enabled`**

```rust
// crates/windows-runtime/src/core/hw_topology.rs (#[cfg(test)])
#[test]
fn hw_topology_evaluates_x86_64_v3_flags_across_intel_amd_and_legacy() {
    // Intel Haswell+ (/proc/cpuinfo nyata: tanpa `osxsave`, melaporkan `abm` bukan `lzcnt`).
    let intel = "processor\t: 0\nflags\t\t: fpu pni ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt xsave avx f16c lahf_lm abm bmi1 avx2 bmi2 fsgsbase\n";
    let res_intel = evaluate_x86_64_v3_flags(intel);
    assert!(res_intel.x86_64_v3);
    assert!(res_intel.missing_v3_flags.is_empty());

    // AMD Zen 2 (x86-64-v3 tanpa fsgsbase, melaporkan `lzcnt` bukan `abm`, string flag langsung).
    let amd = "cx16 lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave lzcnt";
    let res_amd = evaluate_x86_64_v3_flags(amd);
    assert!(res_amd.x86_64_v3);
    assert!(res_amd.missing_v3_flags.is_empty());

    // Pre-v3 CPU: kurang `avx2`, `bmi2`, `cx16`, dan token substring palsu (`avx2_fake`) tidak boleh cocok.
    let legacy = "flags : lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2_fake bmi1 f16c fma movbe xsave abm";
    let res_leg = evaluate_x86_64_v3_flags(legacy);
    assert!(!res_leg.x86_64_v3);
    assert!(res_leg.missing_v3_flags.contains(&"cx16"));
    assert!(res_leg.missing_v3_flags.contains(&"avx2"));
    assert!(res_leg.missing_v3_flags.contains(&"bmi2"));

    // Input kosong / tanpa `abm` maupun `lzcnt`.
    let no_lzcnt = "cx16 lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave";
    let res_no_lz = evaluate_x86_64_v3_flags(no_lzcnt);
    assert!(!res_no_lz.x86_64_v3);
    assert_eq!(res_no_lz.missing_v3_flags.as_slice(), &["lzcnt/abm"]);
    assert!(!evaluate_x86_64_v3_flags("").x86_64_v3);
}

// crates/windows-runtime/src/core/gpu_select.rs (#[cfg(test)])
#[test]
fn gpu_select_maps_vk_driver_id_for_radv_amdvlk_nvidia_nvk_anv_and_llvmpipe() {
    assert_eq!(GpuDriverId::from_vk_driver_id(1), GpuDriverId::AmdProprietary);
    assert_eq!(GpuDriverId::from_vk_driver_id(2), GpuDriverId::AmdOpenSource);
    assert_eq!(GpuDriverId::from_vk_driver_id(3), GpuDriverId::MesaRadv);
    assert_eq!(GpuDriverId::from_vk_driver_id(4), GpuDriverId::NvidiaProprietary);
    assert_eq!(GpuDriverId::from_vk_driver_id(6), GpuDriverId::IntelOpenSourceMesa);
    assert_eq!(GpuDriverId::from_vk_driver_id(13), GpuDriverId::MesaLlvmpipe);
    assert_eq!(GpuDriverId::from_vk_driver_id(24), GpuDriverId::MesaNvk);
    assert_eq!(GpuDriverId::from_vk_driver_id(0), GpuDriverId::Other(0));
    assert_eq!(GpuDriverId::from_vk_driver_id(999), GpuDriverId::Other(999));

    assert_eq!(GpuDriverId::MesaRadv.label(), "radv");
    assert_eq!(GpuDriverId::AmdOpenSource.label(), "amdvlk");
    assert_eq!(GpuDriverId::AmdProprietary.label(), "amd-pro");
    assert_eq!(GpuDriverId::NvidiaProprietary.label(), "nvidia");
    assert_eq!(GpuDriverId::MesaNvk.label(), "nvk");
    assert_eq!(GpuDriverId::IntelOpenSourceMesa.label(), "anv");
    assert_eq!(GpuDriverId::MesaLlvmpipe.label(), "llvmpipe");
    assert_eq!(GpuDriverId::Other(7).label(), "other");
}

// crates/linux-host/src/platform/hw_info.rs (#[cfg(test)])
#[test]
fn hw_info_probes_fsgsbase_from_auxv_deterministically() {
    let first = host_fsgsbase_enabled();
    let second = host_fsgsbase_enabled();
    assert_eq!(first, second);
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run:
```bash
cargo test -p windows-runtime -- hw_topology_evaluates_x86_64_v3_flags && \
cargo test -p linux-host --lib -- hw_info_probes_fsgsbase_from_auxv
```
Expected: FAIL compile (`evaluate_x86_64_v3_flags`, `GpuDriverId`, dan `host_fsgsbase_enabled` belum ada).

- [ ] **Step 3: Implementasikan `evaluate_x86_64_v3_flags`, `GpuDriverId`, dan `host_fsgsbase_enabled`**

1. Di `crates/windows-runtime/src/core/hw_topology.rs`:
   - Tambah `use smallvec::SmallVec;`, `pub struct CpuIsaProfile`, dan `#[must_use] pub fn evaluate_x86_64_v3_flags(cpuinfo_text: &str) -> CpuIsaProfile`.
   - Ekstrak daftar flag: bila input mengandung baris berawalan `"flags"` diikuti `':'`, ambil slice setelah `':'` pada baris pertama tersebut; selainnya perlakukan seluruh `cpuinfo_text` sebagai daftar token dipisahkan whitespace.
   - Cek 15 flag wajib (`cx16`, `lahf_lm`, `pni`, `popcnt`, `sse4_1`, `sse4_2`, `ssse3`, `avx`, `avx2`, `bmi1`, `bmi2`, `f16c`, `fma`, `movbe`, `xsave`) dengan pencocokan token eksak (`flags_slice.split_whitespace().any(|tok| tok == req)`), lalu cek `abm || lzcnt` (bila keduanya absen, dorong `"lzcnt/abm"`). `x86_64_v3 = missing_v3_flags.is_empty()`.
2. Di `crates/windows-runtime/src/core/gpu_select.rs`:
   - Tambah `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum GpuDriverId` dengan varian `AmdProprietary`, `AmdOpenSource`, `MesaRadv`, `NvidiaProprietary`, `IntelOpenSourceMesa`, `MesaLlvmpipe`, `MesaNvk`, `Other(u32)`, plus `from_vk_driver_id(u32) -> Self` (memetakan konstanta resmi Khronos `VkDriverId`: `1, 2, 3, 4, 6, 13, 24`) dan `label(&self) -> &'static str`.
3. Di `crates/linux-host/src/runtime/thread/teb_peb.rs`:
   - Tambah `pub(crate) fn fsgsbase_supported() -> bool { ensure_fsgsbase_initialized(); FSGSBASE_STATE.load(Ordering::Acquire) == 2 }`.
4. Di `crates/linux-host/src/platform/hw_info.rs`:
   - Tambah `#[must_use] pub fn host_fsgsbase_enabled() -> bool { crate::runtime::thread::teb_peb::fsgsbase_supported() }` dengan kernel-doc menjelaskan basis `AT_HWCAP2 & HWCAP2_FSGSBASE`.

- [ ] **Step 4: Verifikasi GREEN (Clippy + Miri + unit tests)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p windows-runtime -- hw_topology gpu_select && \
cargo test -p linux-host --lib -- platform::hw_info
```
Expected: 0 warning Clippy, Miri PASS 0 UB, dan seluruh test PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/core/{hw_topology.rs,gpu_select.rs} crates/linux-host/src/{runtime/thread/teb_peb.rs,platform/hw_info.rs}
git commit -m "feat(hw): add x86-64-v3 CPU ISA evaluator, AT_HWCAP2 FSGSBASE probe, and VkDriverId classifier"
```

---

### Task 3: Vulkan Surface Format Filter Gated `DXVK_HUD` (#15) & Dispatch Per-`VkInstance` (#18)

**Files:**
- Create: `crates/wayland-runner/src/backend/vulkan/dispatch.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/mod.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/bridge.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/surface_formats.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/tests.rs`

**Interfaces:**
- Consumes: `VulkanLibrary` (`bridge.rs`), `VkSurfaceFormatKhr`, `VkSurfaceFormat2Khr`
- Produces:
  - `backend::vulkan::dispatch::{InstanceProcs, InstanceDispatchTable}` (`merge_instance_procs`, `record_physical_devices`, `lookup_by_instance`, `lookup_by_physical_device`, `evict_instance`)
  - `backend::vulkan::bridge::vk_instance_proc<F: Copy>(vk: &VulkanLibrary, instance: u64, name: &CStr) -> Option<F>` (`pub(super) unsafe fn`, dikonsumsi juga di Task 4 `gpu_select.rs`)
  - `backend::vulkan::surface_formats::{should_filter_sdr_for_hud_env, filter_sdr_formats_if_needed, filter_sdr_formats2_if_needed}`
  - Intercept `vkDestroyInstance` di `bridge.rs` yang membersihkan entri `InstanceDispatchTable` sebelum memanggil host `vkDestroyInstance`

- [ ] **Step 1: Tulis 2 unit test gagal (RED) untuk Review Focus #2 & filter `DXVK_HUD` di `crates/wayland-runner/src/backend/vulkan/tests.rs`**

```rust
#[test]
fn vulkan_surface_formats_filters_only_when_dxvk_hud_enabled() {
    assert!(!should_filter_sdr_for_hud_env(None));
    assert!(!should_filter_sdr_for_hud_env(Some("")));
    assert!(!should_filter_sdr_for_hud_env(Some("   ")));
    assert!(!should_filter_sdr_for_hud_env(Some("0")));
    assert!(should_filter_sdr_for_hud_env(Some("1")));
    assert!(should_filter_sdr_for_hud_env(Some("fps,memory,compiler")));

    let base = vec![
        VkSurfaceFormatKhr {
            format: 64, // VK_FORMAT_A2B10G10R10_UNORM_PACK32
            color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
        },
        VkSurfaceFormatKhr {
            format: VK_FORMAT_B8G8R8A8_UNORM,
            color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
        },
        VkSurfaceFormatKhr {
            format: 64,
            color_space: 1_000_104_002, // VK_COLOR_SPACE_HDR10_ST2084_EXT
        },
    ];
    let mut off = base.clone();
    filter_sdr_formats_if_needed(&mut off, false);
    assert_eq!(off.len(), 3, "10-bit SDR must remain untouched when DXVK_HUD is off");

    let mut on = base;
    filter_sdr_formats_if_needed(&mut on, true);
    assert_eq!(on.len(), 2);
    assert_eq!(on[0].format, VK_FORMAT_B8G8R8A8_UNORM);
    assert_eq!(on[1].color_space, 1_000_104_002);
}

#[test]
fn vulkan_instance_dispatch_isolates_multiple_instances_and_evicts_on_destroy() {
    let mut tbl = InstanceDispatchTable::default();
    let procs_a = InstanceProcs {
        create_wayland_surface: 0x1001,
        wayland_present_support: 0x1002,
        get_surface_formats: 0x1003,
        get_surface_formats2: 0x1004,
        destroy_instance: 0x1005,
    };
    let procs_b = InstanceProcs {
        create_wayland_surface: 0x2001,
        wayland_present_support: 0x2002,
        get_surface_formats: 0x2003,
        get_surface_formats2: 0x2004,
        destroy_instance: 0x2005,
    };
    tbl.merge_instance_procs(0xA000, procs_a);
    tbl.merge_instance_procs(0xB000, procs_b);
    tbl.record_physical_devices(0xA000, &[0xA1, 0xA2]);
    tbl.record_physical_devices(0xB000, &[0xB1]);

    assert_eq!(tbl.lookup_by_physical_device(0xA1).get_surface_formats, 0x1003);
    assert_eq!(tbl.lookup_by_physical_device(0xB1).get_surface_formats, 0x2003);
    assert_eq!(tbl.lookup_by_instance(0xA000).create_wayland_surface, 0x1001);

    // Eviksi instance A: tidak mengganggu B, dan `destroy_instance` A dikembalikan.
    let evicted_a = tbl.evict_instance(0xA000);
    assert_eq!(evicted_a.destroy_instance, 0x1005);
    assert_eq!(tbl.lookup_by_physical_device(0xB1).get_surface_formats2, 0x2004);
    // Physical device A kini tidak lagi memetakan ke procs A.
    assert_ne!(tbl.lookup_by_physical_device(0xA1).get_surface_formats, 0x1003);

    // Eviksi handle 0 aman (no-op) dan eviksi instance terakhir membersihkan fallback.
    assert_eq!(tbl.evict_instance(0).destroy_instance, 0);
    assert_eq!(tbl.evict_instance(0xB000).destroy_instance, 0x2005);
    assert_eq!(tbl.lookup_by_physical_device(0xB1).get_surface_formats, 0);
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner --bin dolphin-shadow -- vulkan_surface_formats_filters_only vulkan_instance_dispatch_isolates --test-threads=1`
Expected: FAIL compile (`should_filter_sdr_for_hud_env`, `filter_sdr_formats_if_needed`, `InstanceDispatchTable` belum ada).

- [ ] **Step 3: Buat `dispatch.rs` dan migrasikan `bridge.rs` & `surface_formats.rs`**

1. Buat `crates/wayland-runner/src/backend/vulkan/dispatch.rs` (didaftarkan `mod dispatch;` di `backend/vulkan/mod.rs`):
   - `#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub(super) struct InstanceProcs` berisi 5 `usize`: `create_wayland_surface`, `wayland_present_support`, `get_surface_formats`, `get_surface_formats2`, `destroy_instance`.
   - `#[derive(Default)] pub(super) struct InstanceDispatchTable` dengan `by_instance: HashMap<u64, InstanceProcs>`, `phys_to_instance: HashMap<u64, u64>`, `fallback_procs: InstanceProcs`.
   - Metode: `merge_instance_procs(&mut self, instance: u64, patch: InstanceProcs)` (menggabungkan field non-zero ke `by_instance[instance]` dan `fallback_procs`), `record_physical_devices(&mut self, instance: u64, devices: &[u64])`, `lookup_by_instance(&self, instance: u64) -> InstanceProcs`, `lookup_by_physical_device(&self, phys: u64) -> InstanceProcs`, `evict_instance(&mut self, instance: u64) -> InstanceProcs` (bila `instance == 0` kembalikan default; hapus dari `by_instance`, `phys_to_instance.retain(|_, inst| *inst != instance)`, segarkan `fallback_procs` dari entri `by_instance` tersisa atau `Default::default()` bila kosong).
   - Helper global `pub(super) fn instance_dispatch() -> &'static Mutex<InstanceDispatchTable>`.
2. Di `crates/wayland-runner/src/backend/vulkan/bridge.rs`:
   - Tambah `pub(super) unsafe fn vk_instance_proc<F: Copy>(vk: &VulkanLibrary, instance: u64, name: &CStr) -> Option<F>` dengan `const { assert!(core::mem::size_of::<F>() == core::mem::size_of::<*mut c_void>()); }` + `transmute_copy`.
   - Hapus 4 atomic global (`RAW_CREATE_WAYLAND_SURFACE`, `RAW_WAYLAND_PRESENT_SUPPORT`, `RAW_GET_SURFACE_FORMATS`, `RAW_GET_SURFACE_FORMATS2`); **pertahankan** `RAW_INST_QUEUE_PRESENT` dan `RAW_DEV_QUEUE_PRESENT` sebagai lock-free `AtomicUsize`.
   - Pada `vk_create_instance`: simpan `vkCreateWaylandSurfaceKHR`, `vkGetPhysicalDeviceWaylandPresentationSupportKHR`, `vkGetPhysicalDeviceSurfaceFormatsKHR`, `vkGetPhysicalDeviceSurfaceFormats2KHR`, dan `vkDestroyInstance` ke `instance_dispatch()`.
   - Pada `vk_enumerate_physical_devices`: setelah `enumerate_raw_physical_devices_with_props` sukses, panggil `instance_dispatch().lock()...record_physical_devices(instance, &raw_handles)`.
   - Pada `vk_get_instance_proc_addr`: untuk `vkGetPhysicalDeviceSurfaceFormatsKHR` dan `vkGetPhysicalDeviceSurfaceFormats2KHR`, simpan alamat raw ke `instance_dispatch().lock()...merge_instance_procs(instance, ...)`; untuk `vkDestroyInstance`, intercept melalui `override_proc_addr` ke `vk_destroy_instance`.
   - Tambah `extern "win64" fn vk_destroy_instance(instance: u64, allocator_ptr: *const u8)`: bila `instance == 0` return; keluarkan `evicted = instance_dispatch().lock()...evict_instance(instance)` **sebelum** memanggil host FFI (lepas lock dulu!), fallback ke `(vk.get_instance_proc_addr)(instance, c"vkDestroyInstance".as_ptr())` bila `evicted.destroy_instance == 0`, lalu panggil host `vkDestroyInstance(instance, allocator_ptr)`.
   - Perbarui `vk_create_win32_surface_khr` dan `vk_get_physical_device_win32_presentation_support_khr` untuk membaca proc pointer via `instance_dispatch()` (`lookup_by_instance` / `lookup_by_physical_device`).
3. Di `crates/wayland-runner/src/backend/vulkan/surface_formats.rs`:
   - Tambah `pub(super) fn should_filter_sdr_for_hud_env(val: Option<&str>) -> bool`, `fn dxvk_hud_filter_enabled() -> bool` (`OnceLock`), `pub(super) fn filter_sdr_formats_if_needed(&mut Vec<VkSurfaceFormatKhr>, enabled: bool)` (memanggil `filter_sdr_a2b10g10r10` yang tetap `pub(super)` agar test eksisting tetap utuh), dan `pub(super) fn filter_sdr_formats2_if_needed(&mut Vec<VkSurfaceFormat2Khr>, enabled: bool)`.
   - Di kedua `extern "win64"` handler, baca `raw_fn` lewat `instance_dispatch().lock()...lookup_by_physical_device(physical_device)` dan jalankan filter hanya bila `dxvk_hud_filter_enabled()` bernilai `true`.

- [ ] **Step 4: Verifikasi GREEN (Clippy + test Vulkan & `wayland-runner`)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p wayland-runner --bin dolphin-shadow -- backend::vulkan --test-threads=1
```
Expected: 0 warning Clippy, seluruh test `backend::vulkan` (termasuk `vulkan_bridge_creates_real_instance_and_wayland_surface`) PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/backend/vulkan/
git commit -m "fix(vulkan): gate SDR 10-bit filter on DXVK_HUD and dispatch instance procs per VkInstance"
```

---

### Task 4: Deteksi ICD Driver & GPL Vulkan, Path Font Distro Modern, & Upgrade `doctor.rs`

**Files:**
- Modify: `crates/windows-runtime/src/core/distro_info.rs`
- Modify: `crates/linux-host/src/platform/prefix_materializer.rs`
- Modify: `crates/wayland-runner/src/win32/gdi32/canvas_font.rs`
- Modify: `crates/wayland-runner/src/graphics_sync.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/gpu_select.rs`
- Modify: `crates/wayland-runner/src/doctor.rs`

**Interfaces:**
- Consumes:
  - `windows_runtime::core::hw_topology::{CpuIsaProfile, evaluate_x86_64_v3_flags}` (Task 2)
  - `windows_runtime::core::gpu_select::GpuDriverId` (Task 2)
  - `linux_host::platform::hw_info::host_fsgsbase_enabled` (Task 2)
  - `backend::vulkan::bridge::vk_instance_proc` (Task 3)
  - `windows_runtime::symbols::BUNDLED_SIDECAR_DLLS` (Wave 2)
- Produces:
  - `windows_runtime::core::distro_info::DoctorHintTopic::{CpuIsaV3, VulkanGpl}`
  - `graphics_sync::{DXVK_ALL_DLLS, VKD3D_REQUIRED_DLLS, WINE_RUNTIME_ALL_DLLS}` (`pub(crate)`)
  - `backend::vulkan::gpu_select::{VkPhysicalDeviceProperties2, VkPhysicalDeviceDriverProperties, has_graphics_pipeline_library}` + field `driver_id: Option<GpuDriverId>`, `driver_name: String`, `has_gpl: bool` pada `VulkanGpuInfo`
  - `doctor::{format_cpu_isa_check, evaluate_vulkan_gpu_lines}` & pemeriksaan `cpu-isa`, ICD+GPL, dan 16 DLL lengkap pada `run_doctor()`

- [ ] **Step 1: Tulis 3 unit test gagal (RED) untuk Review Focus #3, sinkronisasi 16 DLL, & `doctor`**

```rust
// crates/wayland-runner/src/graphics_sync.rs (#[cfg(test)])
#[test]
fn graphics_sync_dll_lists_match_bundled_sidecar_catalog() {
    let mut combined: Vec<&str> = Vec::new();
    combined.extend_from_slice(DXVK_ALL_DLLS);
    combined.extend_from_slice(VKD3D_REQUIRED_DLLS);
    combined.extend_from_slice(WINE_RUNTIME_ALL_DLLS);
    assert_eq!(combined.len(), windows_runtime::symbols::BUNDLED_SIDECAR_DLLS.len());
    for dll in windows_runtime::symbols::BUNDLED_SIDECAR_DLLS {
        assert!(combined.contains(dll), "missing bundled sidecar DLL: {dll}");
    }
}

// crates/wayland-runner/src/backend/vulkan/gpu_select.rs (#[cfg(test)])
#[test]
fn vulkan_gpu_select_abi_driver_props_and_gpl_extension_detection() {
    assert_eq!(core::mem::size_of::<VkPhysicalDeviceProperties2>(), 840);
    assert_eq!(core::mem::offset_of!(VkPhysicalDeviceProperties2, properties), 16);
    assert_eq!(core::mem::size_of::<VkPhysicalDeviceDriverProperties>(), 536);
    assert_eq!(core::mem::offset_of!(VkPhysicalDeviceDriverProperties, driver_id), 16);
    assert_eq!(core::mem::offset_of!(VkPhysicalDeviceDriverProperties, driver_name), 20);
    assert!(has_graphics_pipeline_library(&[
        b"VK_KHR_swapchain",
        b"VK_EXT_graphics_pipeline_library",
    ]));
    assert!(!has_graphics_pipeline_library(&[b"VK_KHR_swapchain"]));
    assert!(!has_graphics_pipeline_library(&[]));
}

// crates/wayland-runner/src/doctor.rs (#[cfg(test)])
#[test]
fn doctor_reports_cpu_v3_hwcap_fsgsbase_icd_driver_gpl_and_wine_runtime_bundle() {
    let ok_isa = evaluate_x86_64_v3_flags(
        "cx16 lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave abm",
    );
    let chk_ok = format_cpu_isa_check(&ok_isa, false, DistroFamily::Arch);
    assert_eq!(chk_ok.name, "cpu-isa");
    assert_eq!(chk_ok.severity, CheckSeverity::Ok);
    assert!(chk_ok.detail.contains("x86-64-v3 ok"));
    assert!(chk_ok.detail.contains("fsgsbase=no"));

    let bad_isa = evaluate_x86_64_v3_flags("sse2 pni");
    let chk_fail = format_cpu_isa_check(&bad_isa, false, DistroFamily::Arch);
    assert_eq!(chk_fail.severity, CheckSeverity::Fail);
    assert!(chk_fail.hint.is_some());

    // GPU RADV 1.3 dengan GPL -> Ok; GPU ANV 1.3 tanpa GPL -> Warn (hint GPL); llvmpipe -> Warn (hint Vulkan 1.3).
    let radv = VulkanGpuInfo {
        index: 0,
        vendor: GpuVendor::Amd,
        driver_id: Some(GpuDriverId::MesaRadv),
        driver_name: "radv".to_string(),
        device_type: GpuDeviceType::Discrete,
        api_version: (1 << 22) | (3 << 12) | 290,
        name: "AMD Radeon RX 7800 XT".to_string(),
        has_gpl: true,
        selected: true,
    };
    let (sev_radv, hint_radv, lines_radv) =
        evaluate_vulkan_gpu_lines(&[radv], DistroFamily::Arch);
    assert_eq!(sev_radv, CheckSeverity::Ok);
    assert!(hint_radv.is_none());
    assert!(lines_radv[0].contains("amd/radv") && lines_radv[0].contains("gpl=yes"));

    let anv_no_gpl = VulkanGpuInfo {
        index: 0,
        vendor: GpuVendor::Intel,
        driver_id: Some(GpuDriverId::IntelOpenSourceMesa),
        driver_name: "anv".to_string(),
        device_type: GpuDeviceType::Integrated,
        api_version: (1 << 22) | (3 << 12) | 275,
        name: "Intel Arc Graphics".to_string(),
        has_gpl: false,
        selected: true,
    };
    let (sev_anv, hint_anv, lines_anv) =
        evaluate_vulkan_gpu_lines(&[anv_no_gpl], DistroFamily::Fedora);
    assert_eq!(sev_anv, CheckSeverity::Warn);
    assert!(hint_anv.is_some_and(|h| h.contains("VK_EXT_graphics_pipeline_library")));
    assert!(lines_anv[0].contains("intel/anv") && lines_anv[0].contains("gpl=no"));

    let sw = VulkanGpuInfo {
        index: 0,
        vendor: GpuVendor::Other(0x10005),
        driver_id: Some(GpuDriverId::MesaLlvmpipe),
        driver_name: "llvmpipe".to_string(),
        device_type: GpuDeviceType::Cpu,
        api_version: (1 << 22) | (3 << 12),
        name: "llvmpipe".to_string(),
        has_gpl: true,
        selected: true,
    };
    let (sev_sw, _, _) = evaluate_vulkan_gpu_lines(&[sw], DistroFamily::Debian);
    assert_eq!(sev_sw, CheckSeverity::Warn);

    // Bundle wine-runtime yang hanya berisi 2 DLL lama wajib gagal cek penuh 10 DLL.
    let tmp = std::env::temp_dir().join(format!("doctor_wine_rt_check_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::create_dir_all(&tmp);
    let _ = std::fs::write(tmp.join("vcruntime140.dll"), b"mz");
    let _ = std::fs::write(tmp.join("msvcp140.dll"), b"mz");
    assert!(!source_has_dlls(&GraphicsSource::Explicit(tmp.clone()), crate::graphics_sync::WINE_RUNTIME_ALL_DLLS));
    let _ = std::fs::remove_dir_all(&tmp);
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run:
```bash
cargo test -p wayland-runner --bin dolphin-shadow -- graphics_sync_dll_lists vulkan_gpu_select_abi_driver_props doctor_reports_cpu_v3 --test-threads=1
```
Expected: FAIL compile (`VkPhysicalDeviceProperties2`, `format_cpu_isa_check`, `evaluate_vulkan_gpu_lines` belum ada).

- [ ] **Step 3: Implementasikan deteksi ICD/GPL, path font distro modern, & upgrade `doctor.rs`**

1. `crates/windows-runtime/src/core/distro_info.rs`:
   - Tambah `DoctorHintTopic::CpuIsaV3` dan `DoctorHintTopic::VulkanGpl` (perbarui pula array `topics` di unit test `distro_info_classifies_modern_and_immutable_distros_and_provides_hints`).
   - Pesan `CpuIsaV3`: menjelaskan kebutuhan CPU modern `x86-64-v3` (Intel Haswell/Gen-4+ atau AMD Zen/Excavator+).
   - Pesan `VulkanGpl`: menjelaskan perlunya `VK_EXT_graphics_pipeline_library` pada driver modern (NVIDIA 550+, Mesa RADV/ANV 24+) untuk mencegah stutter kompilasi shader.
2. `crates/linux-host/src/platform/prefix_materializer.rs` & `crates/wayland-runner/src/win32/gdi32/canvas_font.rs`:
   - Di `prefix_materializer.rs` (`ALIASES`): tambahkan path Fedora/Nobara/Bazzite (`/usr/share/fonts/liberation-sans/...`, `/usr/share/fonts/google-noto/...`, `/usr/share/fonts/dejavu-sans-fonts/...`, `/usr/share/fonts/liberation-serif/...`, `/usr/share/fonts/liberation-mono/...`) dan NixOS (`/run/current-system/sw/share/X11/fonts/...`) sebagai kandidat fallback.
   - Di `canvas_font.rs`: tambahkan kandidat fallback NixOS (`/run/current-system/sw/share/X11/fonts/...`) di akhir daftar fallback.
3. `crates/wayland-runner/src/graphics_sync.rs`:
   - Ubah `DXVK_ALL_DLLS`, `VKD3D_REQUIRED_DLLS`, `WINE_RUNTIME_ALL_DLLS` menjadi `pub(crate) const`.
4. `crates/wayland-runner/src/backend/vulkan/gpu_select.rs`:
   - Definisikan `VkPhysicalDeviceProperties2` (`size = 840`, `align = 8`, `s_type = 1_000_059_001`) dan `VkPhysicalDeviceDriverProperties` (`size = 536`, `align = 8`, `s_type = 1_000_196_000`) beserta compile-time `size_of!`/`align_of!`/`offset_of!` assertions.
   - Tambah `pub(crate) fn has_graphics_pipeline_library(ext_names: &[&[u8]]) -> bool`.
   - Pada `probe_vulkan_gpus`: pakai `super::bridge::vk_instance_proc` untuk `vkGetPhysicalDeviceProperties2` (hanya dipanggil bila `(maj, min) >= (1, 2)` untuk mengisi `driver_id` & `driver_name`), `vkEnumerateDeviceExtensionProperties` (untuk mengisi `has_gpl`), dan `vkDestroyInstance`.
5. `crates/wayland-runner/src/doctor.rs`:
   - Tambah `format_cpu_isa_check` + `check_cpu_isa(family)` membaca `/proc/cpuinfo` dan `host_fsgsbase_enabled()`.
   - Tambah `evaluate_vulkan_gpu_lines` untuk memformat `gpu[idx] [dGPU|iGPU|...] [vendor/driver] Name (Vulkan M.m.p, gpl=yes|no) [selected]` (bila `driver_id` adalah `None` pada GPU Vulkan < 1.2, tampilkan `[vendor]` saja tanpa slash kosong) serta menetapkan `Warn` + hint `VulkanVersion13` atau `VulkanGpl`.
   - Perkuat `check_graphics_dlls` memakai `crate::graphics_sync::{DXVK_ALL_DLLS, VKD3D_REQUIRED_DLLS, WINE_RUNTIME_ALL_DLLS}` (cek penuh 4 + 2 + 10 = 16 DLL!).
   - Perluas `check_fonts` untuk juga memindai `/run/current-system/sw/share/X11/fonts` dan `${HOME}/.local/share/fonts`.
   - Masukkan `check_cpu_isa(distro.family)` pada awal daftar `checks` di `run_doctor()`.

- [ ] **Step 4: Verifikasi GREEN (Clippy + Miri `windows-runtime` + test `linux-host` & `wayland-runner`)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p windows-runtime -- distro_info && \
cargo test -p wayland-runner --bin dolphin-shadow -- graphics_sync vulkan::gpu_select doctor --test-threads=1
```
Expected: 0 warning Clippy, Miri PASS, seluruh test `graphics_sync`, `vulkan::gpu_select`, dan `doctor` PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/core/distro_info.rs crates/linux-host/src/platform/prefix_materializer.rs crates/wayland-runner/src/{win32/gdi32/canvas_font.rs,graphics_sync.rs,backend/vulkan/gpu_select.rs,doctor.rs}
git commit -m "feat(compat): detect Vulkan ICD driver and GPL, expand modern distro fonts, and upgrade doctor"
```

---

### Task 5: Ekstensi `ProfileConfig` (`env = KEY=VALUE` + Denylist + Validasi Profil Repo)

**Files:**
- Modify: `crates/wayland-runner/src/profile.rs`

**Interfaces:**
- Consumes: `windows_runtime::core::compat_config::{DriverMode, parse_driver_mode}`
- Produces:
  - `ProfileConfig.env: Vec<(String, String)>`
  - `pub(crate) fn is_forbidden_profile_env_key(key: &str) -> bool` (dikonsumsi ulang di Task 6 `launch_env.rs` sebagai defense-in-depth)
  - Validasi ketat seluruh `profiles/*.conf` repo di `profile_repo_shipped_conf_files_parse_cleanly`

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `env = KEY=VALUE` & Review Focus #4, serta perluas test profil repo**

```rust
// crates/wayland-runner/src/profile.rs (#[cfg(test)])
#[test]
fn profile_parser_parses_multiple_env_entries_and_rejects_invalid_or_forbidden_keys() {
    let ok_conf = "\
match_exe = Demo.exe
env = MESA_SHADER_CACHE_MAX_SIZE=20G
env = DXVK_CONFIG=d3d11.maxFrameLatency=1
env = VKD3D_CONFIG=force_static_cbv
env = EMPTY_ALLOWED=
";
    let cfg = match parse_profile_conf(ok_conf) {
        Ok(c) => c,
        Err(err) => panic!("expected valid env entries: {err}"),
    };
    assert_eq!(
        cfg.env,
        vec![
            ("MESA_SHADER_CACHE_MAX_SIZE".to_string(), "20G".to_string()),
            ("DXVK_CONFIG".to_string(), "d3d11.maxFrameLatency=1".to_string()),
            ("VKD3D_CONFIG".to_string(), "force_static_cbv".to_string()),
            ("EMPTY_ALLOWED".to_string(), String::new()),
        ]
    );

    // Tolak seluruh pola terlarang (case-insensitive) dan sintaks rusak.
    for bad in [
        "env = NO_EQUALS\n",
        "env = =value\n",
        "env = BAD-KEY=1\n",
        "env = LD_PRELOAD=/tmp/x.so\n",
        "env = ld_library_path=/tmp\n",
        "env = WIN64_PREFIX=/tmp/p\n",
        "env = XDG_RUNTIME_DIR=/tmp\n",
        "env = DEBUG_INFO=1\n",
        "env = dxvk_log_level=info\n",
        "env = VKD3D_DEBUG=warn\n",
        "env = VKD3D_SHADER_DEBUG=trace\n",
        "env = PATH=/bin\n",
        "env = HOME=/root\n",
        "env = WAYLAND_DISPLAY=wayland-9\n",
        "env = GPU=nvidia\n",
        "env = WINEPREFIX=/tmp\n",
    ] {
        assert!(parse_profile_conf(bad).is_err(), "expected rejection for: {bad:?}");
    }
}
```
Dan perluas `profile_repo_shipped_conf_files_parse_cleanly` untuk memverifikasi `count >= 3`, `is_valid_profile_id(stem)`, dan `!cfg.match_exe.is_empty()` untuk setiap file `profiles/*.conf`.

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner --bin dolphin-shadow -- profile_parser_parses_multiple_env_entries --test-threads=1`
Expected: FAIL compile (`no field env on type ProfileConfig`).

- [ ] **Step 3: Implementasikan `env = KEY=VALUE` & `is_forbidden_profile_env_key` di `crates/wayland-runner/src/profile.rs`**

1. Tambah `pub(crate) env: Vec<(String, String)>` pada `ProfileConfig`.
2. Tambah `pub(crate) fn is_forbidden_profile_env_key(key: &str) -> bool`:
   - Cek case-insensitive (`eq_ignore_ascii_case` / uppercase prefix check):
     - Prefix terlarang: `"LD_"`, `"WIN64_"`, `"XDG_"`.
     - Key terlarang tepat: `"DEBUG_INFO"`, `"DXVK_LOG_LEVEL"`, `"VKD3D_DEBUG"`, `"VKD3D_SHADER_DEBUG"`, `"PROFILE"`, `"PREFIX"`, `"GPU"`, `"WINEPREFIX"`, `"STEAM_COMPAT_DATA_PATH"`, `"BLOCK_FIRST_REQ"`, `"STUB_WINTRUST"`, `"COMPAT_BUILTIN_DOS_STUB"`, `"ELEVATED_TOKEN"`, `"PATH"`, `"HOME"`, `"WAYLAND_DISPLAY"`.
3. Di `parse_profile_conf`, tambah cabang `"env"`:
   - Pecah `val.split_once('=')` (menjaga seluruh `=` tambahan di bagian value!).
   - Validasi `env_key` non-kosong & seluruh byte `b.is_ascii_alphanumeric() || b == b'_'`.
   - Tolak jika `is_forbidden_profile_env_key(env_key)` mengembalikan `true` dengan pesan error menyertakan `line_no`.
   - Dorong `(env_key.to_string(), env_val.trim().to_string())` ke `cfg.env`.

- [ ] **Step 4: Verifikasi GREEN**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p wayland-runner --bin dolphin-shadow -- profile::tests --test-threads=1
```
Expected: 0 warning Clippy, seluruh test `profile::tests` (termasuk 3 file `profiles/{hsr,wuwa,zzz}.conf`) PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/profile.rs
git commit -m "feat(profile): support declarative env entries with denylist and strict repo profile validation"
```

---

### Task 6: Pecah `cli.rs` → `cli/` & Ekstrak `launch_env.rs` dari `main.rs`

**Files:**
- Delete: `crates/wayland-runner/src/cli.rs`
- Create: `crates/wayland-runner/src/cli/mod.rs`
- Create: `crates/wayland-runner/src/cli/args.rs`
- Create: `crates/wayland-runner/src/cli/prefix_env.rs`
- Create: `crates/wayland-runner/src/cli/tests.rs`
- Create: `crates/wayland-runner/src/launch_env.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `profile::{ProfileConfig, is_forbidden_profile_env_key}`, `debug::init_from_env`
- Produces:
  - `crate::cli::*` — mempertahankan 100% permukaan publik lama (`USAGE`, `CliCommand`, `ParsedRunArgs`, `parse_run_args`, `classify_cli_command`, `resolve_env_profile_spec`, `set_canonical_prefix_flag`, `prepare_dxvk_state_cache_windows_path`, `resolve_ipc_root`, `IpcTempDirGuard`, `EXIT_IPC_TEMP_DIR`, `cleanup_ipc_temp_dir_on_exit`, `build_quoted_cmdline`, `SteamShimLaunchPlan`, `build_steam_shim_launch_plan`, `resolve_auto_drive_d_flag`, `resolve_prefix_path`, `merge_default_guest_args`, `resolve_steam_shim_candidates`)
  - `crate::launch_env::{EnvAssignment, plan_launch_env, apply_launch_env, resolve_active_profile, resolve_launch_compat}`

- [ ] **Step 1: Pecah `cli.rs` menjadi `cli/{mod.rs, args.rs, prefix_env.rs, tests.rs}` dan tulis test gagal (RED) untuk `launch_env` (Review Focus #4 & #5)**

1. Pindahkan konten `cli.rs` tanpa mengubah perilaku apa pun ke:
   - `cli/mod.rs`: `pub(crate) const USAGE` + `mod args; mod prefix_env; #[cfg(test)] mod tests;` + re-export `pub(crate) use args::*; pub(crate) use prefix_env::*;`.
   - `cli/args.rs`: `ParsedRunArgs`, `parse_run_args`, `CliCommand`, `classify_cli_command`, `resolve_env_profile_spec`, `set_canonical_prefix_flag`.
   - `cli/prefix_env.rs`: `current_euid`, `prepare_dxvk_state_cache_windows_path`, `resolve_ipc_root`, `IpcTempDirGuard`, `EXIT_IPC_TEMP_DIR`, `cleanup_ipc_temp_dir_on_exit`, `quote_windows_arg`, `build_quoted_cmdline`, `SteamShimLaunchPlan`, `build_steam_shim_launch_plan`, `resolve_auto_drive_d_flag`, `resolve_prefix_path`, `merge_default_guest_args`, `resolve_steam_shim_candidates`.
   - `cli/tests.rs`: seluruh unit test `cli.rs` eksisting.
2. Tambah `mod launch_env;` di `main.rs` dan tulis unit test RED berikut di `crates/wayland-runner/src/launch_env.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_env_respects_shell_debug_profile_and_hardware_precedence() {
        let profile_env = vec![
            ("MESA_SHADER_CACHE_MAX_SIZE".to_string(), "20G".to_string()),
            ("VKD3D_CONFIG".to_string(), "force_static_cbv".to_string()),
            ("DXVK_CONFIG".to_string(), "d3d11.maxFrameLatency=1".to_string()),
            // Defense-in-depth: key terlarang dari profil tetap disaring.
            ("DXVK_LOG_LEVEL".to_string(), "info".to_string()),
            ("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string()),
        ];

        // 1. Mode ThinPrefix dengan shell menimpa `__GL_SHADER_DISK_CACHE_SIZE` dan `VKD3D_CONFIG`.
        let planned = plan_launch_env(
            &profile_env,
            Some("C:\\dxvk_cache"),
            |k| matches!(k, "__GL_SHADER_DISK_CACHE_SIZE" | "VKD3D_CONFIG"),
        );
        let find = |k: &str| planned.iter().find(|e| e.key == k);
        assert_eq!(find("MESA_SHADER_CACHE_MAX_SIZE").map(|e| e.value.as_str()), Some("20G"));
        assert_eq!(find("MESA_SHADER_CACHE_DISABLE").map(|e| e.value.as_str()), Some("false"));
        assert_eq!(find("__GL_SHADER_DISK_CACHE").map(|e| e.value.as_str()), Some("1"));
        assert_eq!(find("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP").map(|e| e.value.as_str()), Some("1"));
        assert!(find("__GL_SHADER_DISK_CACHE_SIZE").is_none(), "shell override must win");
        assert!(find("VKD3D_CONFIG").is_none(), "shell override must beat profile");
        assert!(find("DXVK_LOG_LEVEL").is_none(), "Wave 1 debug invariant must not be overridden");
        assert!(find("LD_PRELOAD").is_none(), "forbidden loader env must be stripped");
        assert_eq!(find("DXVK_STATE_CACHE_PATH").map(|e| (e.value.as_str(), e.set_guest_env)), Some(("C:\\dxvk_cache", true)));
        assert_eq!(find("DXVK_SHADER_CACHE_PATH").map(|e| (e.value.as_str(), e.set_guest_env)), Some(("C:\\dxvk_cache", true)));
        assert_eq!(find("DXVK_CONFIG").map(|e| (e.value.as_str(), e.set_guest_env)), Some(("d3d11.maxFrameLatency=1", true)));

        // 2. Mode FlatLegacy (tanpa prefix cache dir): env profil & default cache shader NVIDIA/Mesa tetap diterapkan.
        let flat = plan_launch_env(&profile_env, None, |_| false);
        assert!(flat.iter().any(|e| e.key == "MESA_SHADER_CACHE_MAX_SIZE" && e.value == "20G"));
        assert!(flat.iter().any(|e| e.key == "__GL_SHADER_DISK_CACHE_SIZE" && e.value == "10737418240"));
        assert!(!flat.iter().any(|e| e.key == "DXVK_STATE_CACHE_PATH"));
    }
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner --bin dolphin-shadow -- launch_env_respects_shell_debug --test-threads=1`
Expected: FAIL compile (`plan_launch_env` belum diimplementasikan).

- [ ] **Step 3: Implementasikan `launch_env.rs` dan rapikan `main.rs`**

1. Di `crates/wayland-runner/src/launch_env.rs`:
   - `#[derive(Clone, Debug, PartialEq, Eq)] pub(crate) struct EnvAssignment { pub(crate) key: String, pub(crate) value: String, pub(crate) set_guest_env: bool }`.
   - `pub(crate) fn plan_launch_env(profile_env: &[(String, String)], thin_prefix_cache_dir: Option<&str>, has_shell_var: impl Fn(&str) -> bool) -> Vec<EnvAssignment>`:
     - Terapkan `profile_env` terlebih dahulu (skip jika `has_shell_var(k)` atau `is_forbidden_profile_env_key(k)`; bila key sama muncul ulang di profil, perbarui nilainya; `set_guest_env = true`).
     - Terapkan default hardware bila belum ada di `has_shell_var` maupun daftar terencana:
       - `("__GL_SHADER_DISK_CACHE", "1", false)`
       - `("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP", "1", false)`
       - `("__GL_SHADER_DISK_CACHE_SIZE", "10737418240", false)`
       - `("MESA_SHADER_CACHE_MAX_SIZE", "10G", false)`
       - `("MESA_SHADER_CACHE_DISABLE", "false", false)`
     - Bila `thin_prefix_cache_dir = Some(dir)`, tambahkan `DXVK_STATE_CACHE_PATH` dan `DXVK_SHADER_CACHE_PATH` (`set_guest_env = true`) jika belum ada di shell maupun profil.
   - `pub(crate) fn apply_launch_env(profile_env: &[(String, String)], thin_prefix_cache_dir: Option<&str>)`:
     - Memanggil `plan_launch_env(..., |k| std::env::var_os(k).is_some())`, lalu untuk tiap assignment menulis `linux_host::win32::kernel32::set_env_value` (bila `set_guest_env`) dan `unsafe { std::env::set_var(&a.key, &a.value) }` dengan `// SAFETY:` yang menjelaskan pemanggilan ketat single-thread sebelum `PeerServerGuard::start()` dan sebelum thread guest dibuat.
   - Pindahkan helper `resolve_bool_opt`, `push_flag_once`, `resolve_active_profile`, dan `resolve_launch_compat` (builder `CompatOptions` + `forwarded_flags` + `gpu_selector` + `driver_mode`) dari `main.rs` ke `launch_env.rs`.
2. Di `crates/wayland-runner/src/main.rs`:
   - Hapus duplikat `USAGE` (gunakan `cli::USAGE`), hapus logika env inline di cabang `ThinPrefix`, dan panggil `launch_env::apply_launch_env(profile_env, win_cache_dir.as_deref())` tepat **setelah** `debug::init_from_env()` + setup prefix (untuk **kedua** `ThinPrefix` dan `FlatLegacy`) dan **sebelum** `PeerServerGuard::start()`.

- [ ] **Step 4: Verifikasi GREEN & ukuran file**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p wayland-runner -- --test-threads=1 && \
wc -l crates/wayland-runner/src/main.rs crates/wayland-runner/src/launch_env.rs crates/wayland-runner/src/cli/*.rs
```
Expected: 0 warning Clippy, seluruh test `wayland-runner` PASS, dan setiap file `<= 600` baris.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/cli/ crates/wayland-runner/src/launch_env.rs crates/wayland-runner/src/main.rs
git rm crates/wayland-runner/src/cli.rs
git commit -m "refactor(wayland-runner): split cli module and extract unified launch_env orchestration"
```

---

### Task 7: Pecah 3 Modul Besar/Oversized (`export_tables.rs`, `ws2_32/mod.rs`, `wayland/pointer_constraints.rs`)

**Files:**
- Delete: `crates/linux-host/src/win32/export_tables.rs`
- Create: `crates/linux-host/src/win32/export_tables/mod.rs`
- Create: `crates/linux-host/src/win32/export_tables/ntdll_ws2.rs`
- Create: `crates/linux-host/src/win32/export_tables/win32_tables.rs`
- Create: `crates/linux-host/src/win32/ws2_32/abi.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/mod.rs`
- Create: `crates/wayland-runner/src/backend/wayland/display_pump.rs`
- Modify: `crates/wayland-runner/src/backend/wayland/{mod.rs, pointer_constraints.rs, tests.rs}`

**Interfaces:**
- Consumes: simbol publik eksisting di `linux_host::win32::{export_tables, ws2_32}` dan `wayland_runner::backend::wayland`
- Produces:
  - 100% backward-compatible public re-exports (`export_tables::{NTDLL_USER_EXPORTS, WS2_32_BSD_ORDINALS, export_specs_for_builtin}`, `ws2_32::{SockAddrIn, WsaBufLayout, WsaPollFdLayout, ...}`, `wayland::{WaylandConnection, ...}`)
  - 0 file produksi non-generated di seluruh workspace yang melampaui 1.000 baris!

- [ ] **Step 1: Pecah `export_tables.rs` (1.003 baris) → `export_tables/{mod.rs, ntdll_ws2.rs, win32_tables.rs}`**

- `ntdll_ws2.rs`: `pub const NTDLL_USER_EXPORTS`, `pub const WS2_32_BSD_ORDINALS`, serta helper resolusi ekspor `ntdll.dll` & `ws2_32.dll`.
- `win32_tables.rs`: `EXTRA_KERNEL32_EXPORTS`, `EXTRA_USER32_EXPORTS`, `EXTRA_GDI32_EXPORTS`, `D3DCOMPILER47_NAMES`, serta cabang pencocokan tabel DLL Win32 lainnya (`kernel32`, `advapi32`, `msvcrt`, `shell32`, `user32`, `gdi32`, `d3dcompiler_47`, dll.).
- `mod.rs`: `pub use ntdll_ws2::{NTDLL_USER_EXPORTS, WS2_32_BSD_ORDINALS};`, `push_unique`, `push_resolved_names`, `pub fn export_specs_for_builtin(...)`, dan `#[cfg(test)] mod tests`.

- [ ] **Step 2: Ekstrak `ws2_32/abi.rs` dari `ws2_32/mod.rs` (1.061 prod baris → ~520 + ~540 baris)**

- Pindahkan seluruh konstanta protokol/error (`AF_INET`, `AF_INET6`, `SOCK_*`, `MSG_*`, `WSA*`, `WIN_POLL*`, `SIO_GET_EXTENSION_FUNCTION_POINTER`, `FD_ACCEPT`), struct ABI `#[repr(C)]` (`SockAddrIn`, `WsaBufLayout`, `WsaPollFdLayout`, `LinuxTimeValLayout`, `SocketOverlappedLayout`, `ProtoEntLayout`) + `const _` asserts, helper translasi murni (`translate_win_msg_flags`, `errno_to_wsa`, `classify_raw_sockaddr`, `translate_win_sockaddr_to_linux`, `map_sockopt_to_linux`, `fmt_decimal_u16`), serta `ws2_wsa_address_to_string_a`/`ws2_wsa_string_to_address_a`/`ws2_inet_ntop_w` ke `crates/linux-host/src/win32/ws2_32/abi.rs`.
- Di `ws2_32/mod.rs`, tambahkan `mod abi; pub use abi::{SockAddrIn, WsaBufLayout, WsaPollFdLayout}; pub(super) use abi::*;` agar seluruh sibling module (`socket.rs`, `dns.rs`, `events.rs`, `reactor.rs`, `reactor_io.rs`, `tests.rs`) kompilasi mulus tanpa perubahan API publik.

- [ ] **Step 3: Ekstrak `wayland/display_pump.rs` dari `pointer_constraints.rs` (1.017 prod baris → ~530 + ~490 baris)**

- Pindahkan `destroy_window`, `roundtrip`, `dispatch_pending`, `sync_pending_clipboard_selection`, `is_disconnected`, `pump_events`, `DisplayPumpOps`, `pump_display_step`, dan `impl Drop for WaylandConnection` (baris 529–1017) ke `crates/wayland-runner/src/backend/wayland/display_pump.rs`.
- Daftarkan `mod display_pump;` di `crates/wayland-runner/src/backend/wayland/mod.rs` dan perbarui `crates/wayland-runner/src/backend/wayland/tests.rs:5` menjadi `use super::display_pump::{DisplayPumpOps, pump_display_step};`.

- [ ] **Step 4: Verifikasi GREEN (Clippy + seluruh test workspace + audit hard cap <= 1.000 prod baris)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test --workspace --exclude wayland-runner && \
cargo test -p wayland-runner -- --test-threads=1 && \
echo "=== NON-GENERATED FILES > 950 LINES ===" && \
find crates/ -name '*.rs' ! -path '*/vulkan/thunks.rs' -print0 | xargs -0 wc -l | awk '$1 > 950 && $2 != "total"' | sort -n
```
Expected: 0 warning Clippy, seluruh test workspace PASS, dan seluruh file produksi non-generated di `crates/` `<= 1.000` baris (file `export_tables/`, `ws2_32/{mod,abi}.rs`, `wayland/{pointer_constraints,display_pump}.rs` semua `<= 650` baris).

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/win32/export_tables/ crates/linux-host/src/win32/ws2_32/ crates/wayland-runner/src/backend/wayland/
git rm crates/linux-host/src/win32/export_tables.rs
git commit -m "refactor(structure): split oversized export_tables, ws2_32, and wayland pointer_constraints modules"
```

---

### Task 8: Template Profil (`profiles/TEMPLATE.conf.example`), Panduan Tambah Game Baru, & Update `AGENTS.md`

**Files:**
- Create: `profiles/TEMPLATE.conf.example`
- Create: `docs/adding-a-new-game.md`
- Modify: `AGENTS.md`

**Interfaces:**
- Consumes: `ProfileConfig` schema & denylist (Task 5), `cli/`, `launch_env.rs` (Task 6), `export_tables/`, `ws2_32/abi.rs`, `wayland/display_pump.rs` (Task 7)
- Produces: Template profil berdokumentasi lengkap (ekstensi `.conf.example` agar tidak dipindai sebagai profil aktif), panduan praktis 5 langkah menambah game baru, dan peta direktori kanonik `AGENTS.md` §10 yang akurat

- [ ] **Step 1: Buat `profiles/TEMPLATE.conf.example`**

Sertakan contoh berdokumentasi komentar untuk seluruh 13 key sah `ProfileConfig` (`match_exe`, `default_args`, `env`, `driver_mode`, `stub_wintrust`, `compat_builtin_dos_stub`, `elevated_token`, `use_steam_shim`, `emulate_parent_process`, `block_first_net_req`, `disabled_exes`, `system32_override_dlls`, `virtual_files`) dan catatan eksplisit tentang denylist `env` (`LD_*`, `WIN64_*`, `XDG_*`, `DEBUG_INFO`, `DXVK_LOG_LEVEL`, `VKD3D_DEBUG`, `VKD3D_SHADER_DEBUG`, dll.).

- [ ] **Step 2: Buat `docs/adding-a-new-game.md`**

Dokumentasikan alur 5 langkah yang ringkas & operasional:
1. Jalankan `dolphin-shadow doctor` untuk memastikan `cpu-isa` (`x86-64-v3`), `/dev/ntsync`, Wayland, Vulkan 1.3 + GPL, dan 16 DLL runtime siap.
2. Jalankan `dolphin-shadow inspect <path/to/Game.exe>` untuk melihat impor DLL & simbol yang hilang sebelum run pertama.
3. Uji jalan awal dengan `DEBUG_INFO=1 dolphin-shadow run --prefix=/tmp/test_game <Game.exe>` (dan `DXVK_HUD=fps,memory,compiler` untuk DX11) guna menangkap `[MISSING]`/`[LOAD-MISS]`/`[PROC-MISS]`.
4. Salin `profiles/TEMPLATE.conf.example` ke `profiles/<id>.conf` (atau `~/.config/dolphin-shadow/profiles/<id>.conf`), isi `match_exe`, flag compat, dan `env = KEY=VAL` tanpa perlu menyentuh kode Rust; verifikasi dengan `cargo test -p wayland-runner -- profile`.
5. Bila game benar-benar memerlukan simbol/DLL Win32 baru, ikuti checklist `AGENTS.md` §10 (dan cantumkan catatan verifikasi online `bash scripts/fetch-graphics-dlls.sh --force` sebelum rilis publik sesuai review #19).

- [ ] **Step 3: Perbarui `AGENTS.md` §10**

Perbarui peta direktori kanonik di `AGENTS.md` §10:
- `crates/linux-host/src/`: tambahkan `export_tables/` pada daftar `win32/{...}` dan catatan `ws2_32/abi.rs`.
- `crates/wayland-runner/src/`: ganti `cli.rs` → `cli/` + tambahkan `launch_env.rs` dan catatan `wayland/display_pump.rs`.

- [ ] **Step 4: Verifikasi template tidak mengganggu scanner `.conf` & seluruh test profil lulus**

Run: `cargo test -p wayland-runner --bin dolphin-shadow -- profile::tests --test-threads=1`
Expected: Seluruh test `profile::tests` PASS (hanya 3 `.conf` yang dipindai, `.conf.example` diabaikan bersih).

- [ ] **Step 5: Commit**

```bash
git add profiles/TEMPLATE.conf.example docs/adding-a-new-game.md AGENTS.md
git commit -m "docs(multigame): add profile template, new-game onboarding guide, and update AGENTS.md map"
```

---

### Task 9: Gerbang Verifikasi Penuh Workspace, Packaging `x86_64-v3`, `doctor`, & Live Smoke Check

**Files:**
- Verify only (perbaiki bila ada regresi atau pelanggaran gerbang).

**Interfaces:**
- Consumes: Seluruh commit Task 1–8 di `.worktrees/wave-4`.
- Produces: Bukti segar audit statis, Clippy 0w, Miri PASS dengan `x86-64-v3`, seluruh test workspace PASS, tarball `x86_64-v3` valid, `doctor` 0 fail, serta live smoke check (`dx12_smoke.exe`, WuWa DX11 tanpa & dengan `DXVK_HUD`, WuWa DX12, HSR, ZZZ).

- [ ] **Step 1: Jalankan audit statis wajib `AGENTS.md` & batas ukuran file**

Run:
```bash
echo "=== 1. NO ALLOW / UNWRAP / EXPECT IN DIFF ===" && \
(git diff 32829e3..HEAD -- 'crates/**/*.rs' | rg '^\+.*(#!?\[allow\(|\.unwrap\(|\.expect\()' || echo "CLEAN: no allow/unwrap/expect") && \
echo "=== 2. NO BANNED HISTORICAL LABELS OR HOME PATH IN CRATES DIFF ===" && \
(git diff 32829e3..HEAD -- 'crates/**/*.rs' | rg -i '^\+.*(/home/budicuy|wave[0-9]|milestone_)' || echo "CLEAN: no banned labels") && \
echo "=== 3. COPYRIGHT HEADER CHECK ===" && \
for f in $(git diff --name-only --diff-filter=AM 32829e3..HEAD -- 'crates/**/*.rs'); do \
  head -n 1 "$f" | grep -qx '// Copyright (c) budicuy by dolphin developer 2026' || { echo "BAD HEADER: $f"; exit 1; }; \
done && echo "CLEAN: all headers valid" && \
echo "=== 4. ALL NON-GENERATED FILES > 950 LINES ===" && \
find crates/ -name '*.rs' ! -path '*/vulkan/thunks.rs' -print0 | xargs -0 wc -l | awk '$1 > 950 && $2 != "total"' | sort -n
```
Expected: Audit 1–3 mencetak `CLEAN`; audit 4 menunjukkan 0 file produksi `> 1.000` baris (hanya file test-only `<= 1.200` baris).

- [ ] **Step 2: Jalankan gerbang penuh Clippy, Miri (`x86-64-v3`), dan seluruh test workspace**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo test --workspace --exclude wayland-runner && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: 0 warning Clippy, Miri 100% PASS (0 UB, 0 leak), dan seluruh unit + E2E test workspace PASS.

- [ ] **Step 3: Verifikasi packaging tarball `linux-x86_64-v3` & `dolphin-shadow doctor`**

1. Jalankan:
   ```bash
   rm -rf /tmp/wave4_dist && \
   RUNTIME_DIR=/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/build/runtime-dlls \
     bash scripts/package-release.sh --no-fetch --out-dir /tmp/wave4_dist && \
   (cd /tmp/wave4_dist && sha256sum -c dolphin-shadow-*-linux-x86_64-v3.tar.zst.sha256) && \
   mkdir -p /tmp/wave4_dist/unpack && \
   tar --zstd -xf /tmp/wave4_dist/dolphin-shadow-*-linux-x86_64-v3.tar.zst -C /tmp/wave4_dist/unpack && \
   grep -qx 'CPU_TARGET=x86-64-v3' /tmp/wave4_dist/unpack/dolphin-shadow-*/version && \
   ls /tmp/wave4_dist/unpack/dolphin-shadow-*/lib/wine-runtime/*.dll | wc -l && \
   rm -rf /tmp/wave4_dist
   ```
   Expected: Tarball `dolphin-shadow-0.1.0-beta.1-linux-x86_64-v3.tar.zst` valid, SHA-256 cocok, `CPU_TARGET=x86-64-v3` tercantum, dan tepat `10` DLL di `lib/wine-runtime/`.
2. Jalankan `WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 target/release/dolphin-shadow doctor` dari root repo utama (`/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`):
   Expected: exit code `0` (`0 fail`), baris `[OK] cpu-isa` memuat `x86-64-v3 ok, fsgsbase=yes`, baris `vulkan` memuat `[nvidia/nvidia]` + `gpl=yes`, dan `[OK] graphics-dlls`.

- [ ] **Step 4: Live smoke check (`dx12_smoke.exe`, WuWa DX11 tanpa & dengan `DXVK_HUD`, WuWa DX12, HSR, ZZZ)**

1. `dx12_smoke.exe` (dari root repo utama agar `build/runtime-dlls` terdeteksi, prefix `/tmp/wave4_dx12`):
   - Quiet: `RC=0`, `stderr` 0 byte, `PASS: dx12-smoke-present`.
   - `DEBUG_INFO=1`: `DRC=0`, `PASS: dx12-smoke-present`, log diagnostik aktif.
2. Smoke singkat (15s) memakai prefix sementara `/tmp/wave4_*` tanpa menyentuh `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` maupun shader cache GPU:
   - WuWa DX11 **tanpa `DXVK_HUD`** (memverifikasi jalur format 10-bit non-terfilter berjalan mulus) & **dengan `DXVK_HUD=fps,memory,compiler`**.
   - WuWa DX12, HSR DX11 (`DXVK_HUD=fps,memory,compiler`), dan ZZZ DX11 (`DXVK_HUD=fps,memory,compiler`).
   - Pastikan 0 crash/trap/panic, cleanup `/tmp/wave4_*`, dan 0 proses orphan (`dolphin-shadow`/`exe`).
