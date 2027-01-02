# Kematangan Kompatibilitas Hardware & Distro Linux Modern (`hw_info`, Seleksi GPU Hybrid, Audio Fallback, & `doctor`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengganti seluruh angka CPU/RAM hardcoded dengan deteksi hardware Linux nyata, menambahkan seleksi GPU hybrid/multi-GPU otomatis + `GPU=`, memperluas audio fallback `PipeWire -> PulseAudio -> ALSA -> SilentTimer`, dan menyediakan perintah diagnostik lintas distro `dolphin-shadow doctor`.

**Architecture:** Seluruh parser dan aturan murni (`hw_topology.rs`, `gpu_select.rs`, `distro_info.rs`) hidup di `crates/windows-runtime` (`#![no_std]`, bebas `unsafe`, lulus Miri). `crates/linux-host` menambahkan syscall `sysinfo`/`sched_getaffinity` serta `platform/hw_info.rs` untuk mengalirkan CPU/RAM asli ke seluruh API Win32/NT/PEB/KUSER/SMBIOS. `crates/wayland-runner` meng-intercept `vkEnumeratePhysicalDevices` dengan selektor GPU (`GPU=`/`--gpu=`), menambahkan fallback `libpulse-simple.so.0` + `libasound.so.2` via `dlopen`, serta menyediakan subcommand `doctor` berbasis `/etc/os-release`.

**Tech Stack:** Rust (edition 2024, `#![no_std]` di 4 crate inti, nol dependency eksternal baru), raw Linux x86-64 syscalls (`sysinfo` = 99, `sched_getaffinity` = 204, `prctl` = 157), `dlopen` runtime (`libvulkan.so.1`, `libpipewire-0.3.so.0`, `libpulse-simple.so.0`, `libasound.so.2`, `libssl.so.3`, `libwayland-client.so.0`).

**Spec:** `docs/superpowers/specs/2026-12-31-hardware-distro-compat-design.md`

## Global Constraints

- Baris 1 setiap file `.rs` wajib persis: `// Copyright (c) budicuy by dolphin developer 2026`.
- Nol `#[allow(...)]`, nol `.unwrap()` / `.expect()` di kode produksi maupun unit test (`cargo clippy --workspace --all-targets -- -D warnings` wajib 0 warning).
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap `#![no_std]` tanpa `std`/`libc` pada target non-test; Miri pada `portable-executable` dan `windows-runtime` wajib 0 UB / 0 leak.
- Dilarang melanggar `AGENTS.md` §2 (penamaan internal bebas `dolphin`/`shadow`), §8 (tetap Wayland-only & `/dev/ntsync`-only), §10 (nol nama game di `crates/`, batas ukuran file soft `<= 600`, hard cap `<= 1.000` prod / `<= 1.200` total; perhatikan `cli.rs` saat ini 1.043 baris!).
- Wajib komentar Linux kernel-doc, komentar `// SAFETY:` tepat di atas setiap blok `unsafe`, dan compile-time `size_of`/`offset_of!` assertion pada setiap struct ABI `#[repr(C)]`.
- Dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`, `/mnt/SSD_Data/GAME/*`, atau `/tmp/hsr_live/user_registry.bin` (SHA-256 `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`).

## Review Focus

- **CPU > 64 core & affinity mask bitshift overflow (`1u64 << 64`)**: `parse_cpu_list_count` dan `active_processor_mask_for` wajib clamp `1..=64` dan mengembalikan `u64::MAX` untuk `64` tanpa panic/overflow (dipin di Task 1 & Task 2).
- **`/proc/meminfo` tanpa baris `MemAvailable` (container/kernel lawas) & `sysinfo.mem_unit > 1`**: `parse_proc_meminfo` wajib fallback ke `MemFree + Buffers + Cached` dan tidak overflow; `sys_sysinfo` wajib mengalikan field RAM dengan `mem_unit` (dipin di Task 1 & Task 2).
- **`vkEnumeratePhysicalDevices` `pPhysicalDevices == NULL` vs buffer lebih kecil dari jumlah GPU (`VK_INCOMPLETE`) & filter `GPU=` tidak cocok**: count query wajib mengembalikan jumlah hasil seleksi, buffer parsial wajib menulis tepat `*pPhysicalDeviceCount` elemen dan mengembalikan `VK_INCOMPLETE`, serta filter eksplisit yang tidak cocok wajib fallback aman ke urutan `Auto` + log warning (bukan 0 GPU) (dipin di Task 3).
- **Worker thread audio `PulseAudio`/`ALSA` saat shutdown & XRUN (`-EPIPE`)**: `Drop` wajib berhenti cepat dan join thread tanpa deadlock; `WIN64_AUDIO_BACKEND=silent` / backend invalid tidak boleh hang atau crash (dipin di Task 4).
- **Deteksi `/etc/os-release` immutable (Bazzite `/run/ostree-booted`, SteamOS `ID=steamos`), distro asing (`Unknown`), dan exit code `doctor`**: `doctor` wajib exit `0` bila hanya ada `[OK]`/`[WARN]` (termasuk `syscall-ud` fallback `seccomp-bpf` dan `gamepad` 0 devices), dan exit `1` hanya bila ada `[FAIL]` kritis (dipin di Task 1 & Task 5).

---

### Task 1: Modul Logika Murni `#![no_std]` di `windows-runtime` (`hw_topology.rs`, `gpu_select.rs`, `distro_info.rs`)

**Files:**
- Create: `crates/windows-runtime/src/core/hw_topology.rs`
- Create: `crates/windows-runtime/src/core/gpu_select.rs`
- Create: `crates/windows-runtime/src/core/distro_info.rs`
- Modify: `crates/windows-runtime/src/core/mod.rs`

**Interfaces:**
- Consumes: `smallvec::SmallVec`.
- Produces (di `windows_runtime::core`):
  - `hw_topology`:
    - `pub const MAX_WIN64_GROUP0_CPUS: u32 = 64;`
    - `pub struct HostMemoryInfo { pub total_ram_bytes: u64, pub avail_ram_bytes: u64, pub total_swap_bytes: u64, pub free_swap_bytes: u64 }`
    - `pub fn clamp_logical_cpus(raw: u32) -> u32`
    - `pub fn active_processor_mask_for(logical_cpus: u32) -> u64`
    - `pub fn parse_cpu_list_count(text: &str) -> Option<u32>`
    - `pub fn parse_proc_meminfo(text: &str) -> Option<HostMemoryInfo>`
    - `pub fn compute_memory_load_percent(total_ram: u64, avail_ram: u64) -> u32`
  - `gpu_select`:
    - `pub enum GpuVendor { Amd, Nvidia, Intel, Other(u32) }` (`from_pci_id(u32) -> Self`, `label(&self) -> &'static str`)
    - `pub enum GpuDeviceType { Discrete, Integrated, Virtual, Cpu, Other }` (`from_vk_type(u32) -> Self`, `tag(&self) -> &'static str`)
    - `pub struct GpuDescriptor { pub vendor_id: u32, pub device_type: GpuDeviceType, pub api_version: u32, pub name: SmallVec<[u8; 128]> }`
    - `pub enum GpuSelector { Auto, DiscreteOnly, IntegratedOnly, Index(usize), NameSubstring(SmallVec<[u8; 64]>) }`
    - `pub fn parse_gpu_selector(spec: &str) -> Result<GpuSelector, ()>`
    - `pub fn select_and_order_gpus(devices: &[GpuDescriptor], selector: &GpuSelector) -> SmallVec<[usize; 8]>`
    - `pub fn vulkan_api_major_minor_patch(api_version: u32) -> (u32, u32, u32)`
  - `distro_info`:
    - `pub enum DistroFamily { Arch, Fedora, FedoraImmutable, SteamOs, Debian, Suse, NixOs, Unknown }` (`as_str(&self) -> &'static str`)
    - `pub enum DoctorHintTopic { NtSync, SyscallUserDispatch, Wayland, VulkanLoader, VulkanVersion13, Audio, OpenSsl, Fonts, GamepadPermissions, GraphicsBundle }`
    - `pub struct DistroInfo { pub pretty_name: SmallVec<[u8; 96]>, pub family: DistroFamily }`
    - `pub fn parse_os_release(content: &str, is_ostree_booted: bool) -> DistroInfo`
    - `pub fn distro_hint(family: DistroFamily, topic: DoctorHintTopic) -> &'static str`

- [ ] **Step 1: Tulis stub modul & unit test RED untuk `hw_topology`, `gpu_select`, dan `distro_info`**

1. Deklarasikan `pub mod distro_info;`, `pub mod gpu_select;`, `pub mod hw_topology;` di `crates/windows-runtime/src/core/mod.rs`.
2. Di `hw_topology.rs`: tulis test RED `hw_topology_parses_cpu_list_meminfo_clamp_and_mask_edges`:
   - `parse_cpu_list_count("0-15\n")` == `Some(16)`, `parse_cpu_list_count("0,2-3,8-11")` == `Some(7)`, `parse_cpu_list_count("0-127")` == `Some(64)`, `parse_cpu_list_count("bad")` == `None`.
   - `active_processor_mask_for(1)` == `1`, `active_processor_mask_for(8)` == `0xFF`, `active_processor_mask_for(64)` == `u64::MAX`, `active_processor_mask_for(0)` == `1`.
   - `parse_proc_meminfo` dengan `MemAvailable` normal, fallback tanpa `MemAvailable` (`MemFree + Buffers + Cached`), serta input rusak (`None`).
3. Di `gpu_select.rs`: tulis test RED `gpu_select_orders_dgpu_first_and_filters_by_index_type_vendor_and_name`:
   - Hybrid `[iGPU Intel, dGPU NVIDIA, CPU llvmpipe]` dengan `Auto` → `[1, 0, 2]`.
   - `DiscreteOnly` → `[1]`, `IntegratedOnly` → `[0]`, `Index(0)` → `[0]`, `Index(9)` → `[]`.
   - `NameSubstring("nvidia")` → `[1]`, `NameSubstring("intel")` → `[0]` (cocok via label vendor meski nama `"UHD Graphics"` tanpa kata Intel).
   - `parse_gpu_selector("")` → `Err(())`, `"dgpu"` → `Ok(DiscreteOnly)`, `"1"` → `Ok(Index(1))`.
4. Di `distro_info.rs`: tulis test RED `distro_info_classifies_modern_and_immutable_distros_and_provides_hints`:
   - CachyOS (`ID=cachyos`, `ID_LIKE=arch`) → `Arch`; Bazzite (`ID=bazzite`, `ID_LIKE=fedora`, `is_ostree_booted=true`) → `FedoraImmutable`; Fedora (`is_ostree_booted=false`) → `Fedora`; SteamOS (`ID=steamos`) → `SteamOs`; Ubuntu/PikaOS (`ID_LIKE=debian`) → `Debian`; openSUSE (`ID_LIKE="opensuse suse"`) → `Suse`; NixOS (`ID=nixos`) → `NixOs`; Gentoo (`ID=gentoo`) → `Unknown`.
   - Semua pasangan `(DistroFamily, DoctorHintTopic)` mengembalikan string non-kosong.

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p windows-runtime -- hw_topology gpu_select distro_info`
Expected: FAIL pada 3 test baru.

- [ ] **Step 3: Implementasikan `hw_topology.rs`, `gpu_select.rs`, dan `distro_info.rs`**

Tulis implementasi `#![no_std]` murni bebas `unsafe`, bebas `.unwrap()`/`.expect()`, lengkap dengan kernel-doc.

- [ ] **Step 4: Verifikasi GREEN, clippy, dan Miri**

Run:
```bash
cargo test -p windows-runtime \
  && cargo clippy -p windows-runtime --all-targets -- -D warnings \
  && cargo +nightly miri test -p windows-runtime -- hw_topology gpu_select distro_info
```
Expected: semua test PASS, clippy 0 warning, Miri 0 UB / 0 leak.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/src/core/
git commit -m "feat(windows-runtime): add pure no_std hw_topology, gpu_select, and distro_info modules"
```

---

### Task 2: Deteksi CPU & RAM Linux Nyata (`linux-host/platform/hw_info.rs`) & Integrasi Seluruh Sumber Win32/NT/PEB/KUSER

**Files:**
- Modify: `crates/linux-host/src/platform/syscall/mod.rs` (tambah `SYS_SYSINFO = 99`, `SYS_SCHED_GETAFFINITY = 204`)
- Modify: `crates/linux-host/src/platform/syscall/proc.rs` (tambah `SysinfoLayout`, `sys_sysinfo`, `sys_sched_getaffinity_count`)
- Create: `crates/linux-host/src/platform/hw_info.rs`
- Modify: `crates/linux-host/src/platform/mod.rs`
- Modify: `crates/linux-host/src/win32/kernel32/locale_misc.rs` (`win64_get_system_info`)
- Modify: `crates/linux-host/src/win32/kernel32/ext_path.rs` (`k32_get_process_affinity_mask`)
- Modify: `crates/linux-host/src/win32/kernel32/stubs.rs` (`k32_get_logical_processor_information_ex`, `k32_global_memory_status`)
- Modify: `crates/linux-host/src/win32/kernel32/ext_time.rs` (`k32_global_memory_status_ex`)
- Modify: `crates/linux-host/src/win32/ntdll/system_info.rs` (`NtQuerySystemInformation(0)`, `NtQuerySystemInformation(1)`, SMBIOS Type 4 `core_count`)
- Modify: `crates/linux-host/src/runtime/image_loader.rs` (`ProcessPeb::allocate`, `KUSER_SHARED_DATA + 0x3C0`)
- Modify: `crates/linux-host/src/runtime/thread/context.rs` (`PEB_NUMBER_OF_PROCESSORS_OFFSET`)
- Modify: `crates/linux-host/src/win32/kernel32/tests/runtime.rs` & `ext_io.rs` (perbarui assert hardcoded `8`/`0xFF` menjadi konsisten dengan `hw_info::logical_cpu_count()`)

**Interfaces:**
- Consumes: `windows_runtime::core::hw_topology::{HostMemoryInfo, active_processor_mask_for, clamp_logical_cpus, compute_memory_load_percent, parse_cpu_list_count, parse_proc_meminfo}`.
- Produces (di `linux_host::platform::hw_info`, juga di-reexport dari `linux_host::platform`):
  - `pub fn logical_cpu_count() -> u32` (cached `AtomicU32`, range `1..=64`)
  - `pub fn active_processor_mask() -> u64`
  - `pub fn query_memory_info() -> HostMemoryInfo` (segar per panggilan: `sys_sysinfo` + `/proc/meminfo` `MemAvailable`)

- [ ] **Step 1: Tulis unit test RED di `crates/linux-host/src/platform/hw_info.rs` & tes konsistensi lintas-API**

Tambahkan test RED:
- `hw_info_reports_real_host_cpus_and_memory_consistently_across_win32_and_nt`:
  - Memverifikasi `logical_cpu_count() >= 1 && <= 64`, `active_processor_mask() == active_processor_mask_for(cpus)`.
  - Memverifikasi `query_memory_info()` melaporkan `total_ram_bytes >= 256 MiB`, `avail_ram_bytes > 0`, `avail_ram_bytes <= total_ram_bytes`.
  - Memverifikasi `GetSystemInfo`, `GetProcessAffinityMask`, `GlobalMemoryStatusEx`, `GlobalMemoryStatus`, dan `NtQuerySystemInformation(0)` semuanya konsisten dengan `hw_info` (bukan hardcoded 8 / 16 GiB kecuali mesin host kebetulan persis demikian — cek `SystemInfo.number_of_processors == hw_info::logical_cpu_count()` dan `GlobalMemoryStatusEx.ull_total_phys == hw_info::query_memory_info().total_ram_bytes`).

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host hw_info_reports_real_host_cpus_and_memory`
Expected: FAIL pada kompilasi/assert sebelum implementasi.

- [ ] **Step 3: Implementasikan syscall `sys_sysinfo`/`sys_sched_getaffinity_count`, `platform/hw_info.rs`, dan sambungkan ke seluruh 9 titik CPU/RAM**

- Pastikan `SysinfoLayout` (`#[repr(C)]`, 112 byte di Linux x86-64) memiliki `const _: () = assert!(core::mem::size_of::<SysinfoLayout>() == 112)` dan `offset_of!` untuk `totalram`, `freeram`, `mem_unit`, serta mengalikan `totalram`/`freeram`/`totalswap`/`freeswap` dengan `u64::from(mem_unit.max(1))`.
- Pastikan `k32_get_logical_processor_information_ex` menghitung `cpus = hw_info::logical_cpu_count()` dinamis (bukan `const LOGICAL_CPU_COUNT: usize = 8`).
- Perbarui assert hardcoded `8` di `kernel32/tests/runtime.rs` dan `ext_io.rs` agar cocok terhadap `hw_info::logical_cpu_count()`.

- [ ] **Step 4: Verifikasi GREEN & clippy**

Run:
```bash
cargo test -p linux-host \
  && cargo clippy --workspace --all-targets -- -D warnings
```
Expected: seluruh 282+ test `linux-host` PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/src/
git commit -m "feat(linux-host): probe real Linux CPU topology and RAM across Win32, NT, PEB, KUSER, and SMBIOS"
```

---

### Task 3: Seleksi GPU Hybrid / Multi-GPU (`GPU=` / `--gpu=`, `vkEnumeratePhysicalDevices` Intercept, & `probe_vulkan_gpus`)

**Files:**
- Create: `crates/wayland-runner/src/backend/vulkan/gpu_select.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/mod.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/bridge.rs`
- Modify: `crates/wayland-runner/src/cli.rs` (minimal edit agar tetap `< 1.120` baris total!)
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `windows_runtime::core::gpu_select::{GpuDescriptor, GpuDeviceType, GpuSelector, GpuVendor, parse_gpu_selector, select_and_order_gpus, vulkan_api_major_minor_patch}`.
- Produces (di `crate::backend::vulkan::gpu_select` & `bridge`):
  - `pub struct VulkanGpuInfo { pub index: usize, pub vendor: GpuVendor, pub device_type: GpuDeviceType, pub api_version: u32, pub name: String, pub selected: bool }`
  - `pub struct VulkanProbeReport { pub instance_api_version: u32, pub gpus: Vec<VulkanGpuInfo> }`
  - `pub fn set_active_gpu_selector(selector: GpuSelector)`
  - `pub fn active_gpu_selector() -> GpuSelector`
  - `pub fn probe_vulkan_gpus(selector: &GpuSelector) -> Result<VulkanProbeReport, String>`
  - CLI `ParsedRunArgs.gpu_spec: Option<String>` mendukung `GPU=<spec>`, `--gpu=<spec>`, dan env `GPU`.

- [ ] **Step 1: Tulis unit test RED di `crates/wayland-runner/src/backend/vulkan/gpu_select.rs`**

Tulis test RED:
- `vulkan_gpu_select_cli_and_selector_parse_and_forward_gpu_flag`:
  - `parse_run_args(&["GPU=nvidia", "app.exe"])` menghasilkan `gpu_spec == Some("nvidia")` dan menyertakan `"--gpu=nvidia"` di `forwarded_flags`.
  - `parse_run_args(&["--gpu=0", "app.exe"])` menghasilkan `gpu_spec == Some("0")`.
  - `parse_run_args(&["GPU=", "app.exe"])` mengembalikan `Err`.
- `vulkan_gpu_select_reorders_handles_respects_count_query_incomplete_and_fallback`:
  - Memverifikasi fungsi helper penulisan handle `write_selected_physical_devices(raw_handles, ordered_indices, count_out, out_buf)`:
    - `out_buf == null` → menulis panjang seleksi ke `*count_out`, return `VK_SUCCESS`.
    - `out_buf` lebih kecil dari jumlah seleksi → menulis tepat `*count_out` handle pertama, return `VK_INCOMPLETE` (`5`).
    - `ordered_indices` kosong (filter eksplisit tidak cocok) → fallback ke urutan `Auto` non-kosong.
- `vulkan_gpu_probe_enumerates_host_devices_cleanly`:
  - Memanggil `probe_vulkan_gpus(&GpuSelector::Auto)` dan memverifikasi jika host memiliki Vulkan ICD, daftar GPU non-kosong dengan tepat satu GPU bertanda `selected == true` (jika host tanpa Vulkan ICD, mengembalikan `Err` bersih tanpa panic).

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner backend::vulkan::gpu_select -- --test-threads=1`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `gpu_select.rs`, intercept `vkEnumeratePhysicalDevices` di `bridge.rs`, serta `GPU=` di `cli.rs`/`main.rs`**

- Definisikan `VkPhysicalDevicePropertiesHeader` (`#[repr(C)]`, minimal 824 byte dengan `const _: () = assert!(core::mem::offset_of!(..., device_type) == 16)` dan `offset_of!(..., device_name) == 20`) untuk membaca `apiVersion`, `vendorID`, `deviceType`, dan `deviceName[256]` langsung dari `vkGetPhysicalDeviceProperties`.
- Intercept `"vkEnumeratePhysicalDevices"` di `override_proc_addr` (`bridge.rs`), memanggil `vkGetInstanceProcAddr(instance, "vkEnumeratePhysicalDevices")` & `"vkGetPhysicalDeviceProperties"` secara aman, lalu menerapkan `select_and_order_gpus` (dengan fallback `Auto` + `[GPU] warning:` bila filter eksplisit tidak cocok satu pun GPU).
- Pastikan `cli.rs` tetap di bawah 1.150 baris total (taruh test `GPU=` baru di `gpu_select.rs`, bukan memperpanjang `cli.rs`).

- [ ] **Step 4: Verifikasi GREEN & clippy**

Run:
```bash
cargo test -p wayland-runner -- --test-threads=1 \
  && cargo clippy --workspace --all-targets -- -D warnings
```
Expected: semua test PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/wayland-runner/src/backend/vulkan/ crates/wayland-runner/src/cli.rs crates/wayland-runner/src/main.rs
git commit -m "feat(vulkan,cli): add hybrid/multi-GPU selection (GPU=/--gpu=), dGPU auto-priority, and Vulkan GPU probe"
```

---

### Task 4: Rantai Fallback Audio (`PipeWire -> PulseAudio -> ALSA -> SilentTimer`)

**Files:**
- Create: `crates/wayland-runner/src/backend/audio/fallback.rs`
- Modify: `crates/wayland-runner/src/backend/audio/mod.rs`
- Modify: `crates/wayland-runner/src/backend/audio/pipewire.rs`

**Interfaces:**
- Consumes: `crate::backend::process::ffi::DynamicLibrary`, `SpscAudioRing`.
- Produces (di `crate::backend::audio::pipewire` & `fallback`):
  - `pub enum AudioBackendMode { PipeWire, PulseAudio, Alsa, SilentTimer }` (`label(&self) -> &'static str`)
  - `pub enum AudioBackendPreference { Auto, PipeWire, PulseAudio, Alsa, Silent }` (`parse(raw: Option<&str>) -> Self`)
  - `fallback::try_open_pulse(rate: u32, ch: u32, ring: Arc<SpscAudioRing>) -> Option<FallbackAudioLive>`
  - `fallback::try_open_alsa(rate: u32, ch: u32, ring: Arc<SpscAudioRing>) -> Option<FallbackAudioLive>`
  - `PipeWireSink::open_with_preference(sample_rate: u32, channels: u32, pref: AudioBackendPreference) -> Self`

- [ ] **Step 1: Tulis unit test RED di `crates/wayland-runner/src/backend/audio/fallback.rs`**

Tulis test RED:
- `audio_backend_preference_parses_all_modes_and_defaults_to_auto`: `"auto"`/`None`/`"unknown"` → `Auto`, `"pipewire"` → `PipeWire`, `"pulse"`/`"pulseaudio"` → `PulseAudio`, `"alsa"` → `Alsa`, `"silent"` → `Silent`.
- `audio_fallback_silent_and_live_open_drop_cleanly_without_hanging`:
  - `PipeWireSink::open_with_preference(48_000, 2, AudioBackendPreference::Silent).mode()` == `AudioBackendMode::SilentTimer`.
  - `PipeWireSink::open_with_preference(48_000, 2, AudioBackendPreference::PulseAudio)` dan `Alsa`: membuka dan di-`drop` bersih dalam `< 500 ms` tanpa panic/deadlock, mengembalikan varian `PulseAudio`/`Alsa` atau jatuh rapi ke `SilentTimer`.

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner backend::audio -- --test-threads=1`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `fallback.rs` (`libpulse-simple.so.0` + `libasound.so.2`) dan integrasikan ke `pipewire.rs`**

- Definisikan `PaSampleSpec` (`#[repr(C)]`, 12 byte dengan `size_of == 12`, `offset_of!(channels) == 8`) untuk `libpulse-simple.so.0`.
- Worker thread pada `FallbackAudioLive` menguras `SpscAudioRing` per ~10 ms (480 frame @ 48 kHz), keluar segera saat `stop: Arc<AtomicBool>` diset di `Drop`, dan pada ALSA melakukan `snd_pcm_prepare` saat menerima `-EPIPE` (`-32`).
- Di `PipeWireSink::open`: baca `WIN64_AUDIO_BACKEND` lewat `AudioBackendPreference::parse`, jalankan rantai `PipeWire -> PulseAudio -> Alsa -> SilentTimer`.

- [ ] **Step 4: Verifikasi GREEN & clippy**

Run:
```bash
cargo test -p wayland-runner backend::audio -- --test-threads=1 \
  && cargo clippy --workspace --all-targets -- -D warnings
```
Expected: semua test audio PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/wayland-runner/src/backend/audio/
git commit -m "feat(audio): add dlopen PulseAudio and ALSA fallback backends behind PipeWire"
```

---

### Task 5: Perintah Diagnostik `dolphin-shadow doctor`

**Files:**
- Create: `crates/wayland-runner/src/doctor.rs`
- Modify: `crates/wayland-runner/src/cli.rs` (tambah `CliCommand::Doctor` untuk `doctor` / `--doctor`)
- Modify: `crates/wayland-runner/src/main.rs` (deklarasi `mod doctor;`, dispatch `CliCommand::Doctor`, update `USAGE`)

**Interfaces:**
- Consumes:
  - `windows_runtime::core::distro_info::{DistroFamily, DistroInfo, DoctorHintTopic, distro_hint, parse_os_release}`
  - `linux_host::platform::hw_info::{logical_cpu_count, query_memory_info}`
  - `crate::backend::vulkan::gpu_select::probe_vulkan_gpus`
  - `crate::backend::audio::pipewire::{AudioBackendMode, PipeWireSink}`
  - `crate::graphics_sync::resolve_component_source`
- Produces (di `crate::doctor`):
  - `pub(crate) enum CheckSeverity { Ok, Warn, Fail }`
  - `pub(crate) struct DoctorCheck { pub name: &'static str, pub severity: CheckSeverity, pub detail: String, pub hint: Option<&'static str> }`
  - `pub(crate) fn compute_exit_code(checks: &[DoctorCheck]) -> i32` (`0` bila nol `Fail`, `1` bila ada `Fail`)
  - `pub(crate) fn run_doctor() -> i32`

- [ ] **Step 1: Tulis unit test RED di `crates/wayland-runner/src/doctor.rs`**

Tulis test RED:
- `doctor_cli_classifies_doctor_subcommand_and_rejects_extra_args`: `classify_cli_command(&["doctor"])` == `Ok(CliCommand::Doctor)`, `["--doctor"]` == `Ok(CliCommand::Doctor)`, `["doctor", "extra"]` → `Err`.
- `doctor_exit_code_is_zero_on_ok_and_warn_and_one_on_fail`: `[Ok, Warn]` → `0`, `[Ok, Fail]` → `1`.
- `doctor_formats_report_with_distro_family_and_hints_only_for_warn_or_fail`: memverifikasi format laporan memuat `Distro`, `Kernel`, `[OK]`/`[WARN]`/`[FAIL]`, `hint:` hanya muncul saat `Warn`/`Fail`, dan baris `Summary: X ok, Y warn, Z fail`.

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner doctor::tests -- --test-threads=1`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `doctor.rs` & wiring `CliCommand::Doctor` di `cli.rs` + `main.rs`**

Implementasikan ke-10 pemeriksaan non-destruktif sesuai Spec §5.4:
1. `ntsync` (`/dev/ntsync` `O_RDWR`, bedakan `ENOENT` vs `EACCES`, `[FAIL]` bila tidak tersedia).
2. `syscall-ud` (`prctl(PR_SET_SYSCALL_USER_DISPATCH=59, PR_SYS_DISPATCH_OFF=0, 0, 0, 0)`, `[WARN]` bila tidak didukung karena ada fallback `seccomp-bpf`).
3. `wayland` (`WaylandConnection::connect()`, `[FAIL]` bila gagal).
4. `cpu/ram` (`hw_info::logical_cpu_count` & `query_memory_info`, `[WARN]` jika total RAM `< 8 GiB`).
5. `vulkan` (`probe_vulkan_gpus` memakai env `GPU` aktif, `[FAIL]` jika loader gagal/0 GPU, `[WARN]` jika GPU terpilih `< Vulkan 1.3` atau bertipe `Cpu`).
6. `audio` (buka+drop singkat `PipeWireSink::open(48_000, 2)` menghormati `WIN64_AUDIO_BACKEND`, `[OK]` untuk `PipeWire`/`PulseAudio`/`Alsa`, `[WARN]` untuk `SilentTimer`).
7. `tls/ca` (`dlopen("libssl.so.3"/".4")` + bundle CA sistem, `[WARN]` bila kurang).
8. `fonts` (hitung berkas `.ttf`/`.otf`/`.ttc` di `/usr/share/fonts` & `/usr/local/share/fonts`, `[WARN]` jika 0).
9. `graphics-dlls` (`graphics_sync::resolve_component_source` untuk DXVK + vkd3d-proton, `[WARN]` jika belum di-stage).
10. `gamepad` (jumlah `/dev/input/event*` readable, `[WARN]` jika 0).

- [ ] **Step 4: Verifikasi GREEN, clippy, dan eksekusi nyata `dolphin-shadow doctor`**

Run:
```bash
cargo test -p wayland-runner -- --test-threads=1 \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo build --release -p wayland-runner \
  && WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 target/release/dolphin-shadow doctor
```
Expected: semua test PASS, clippy 0 warning, `dolphin-shadow doctor` mencetak laporan lengkap 10 baris + daftar GPU + `Summary:` dan keluar `0`.

- [ ] **Step 5: Commit Task 5**

```bash
git add crates/wayland-runner/src/doctor.rs crates/wayland-runner/src/cli.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): add distro-aware dolphin-shadow doctor diagnostics command"
```

---

### Task 6: Gerbang Verifikasi Penuh (Clippy, Full Suite, Miri, Live `doctor` + `GPU=` + DX12 + Zero-Regression ZZZ & HSR)

**Files:**
- Verify only (perbaikan TDD hanya jika ditemukan kegagalan).

**Interfaces:**
- Consumes: `target/release/dolphin-shadow`, `scripts/package-release.sh`, `fixtures/dx12-smoke/build/dx12_smoke.exe`, game lokal ZZZ & HSR (READ-ONLY).
- Produces: Bukti segar lulus 100% seluruh gerbang kualitas, tarball rilis terbarui, uji live `doctor`, `GPU=auto` DX12 smoke, serta zero-regression ZZZ & HSR dari tarball ekstrak.

- [ ] **Step 1: Jalankan full workspace tests, clippy, dan Miri**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings \
  && cargo test -p portable-executable -p windows-runtime -p linux-host -p executable-runner \
  && cargo test -p wayland-runner -- --test-threads=1 \
  && cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: 0 warning, seluruh test workspace PASS, Miri 0 UB / 0 leak.

- [ ] **Step 2: Bangun ulang tarball rilis dan uji `doctor` + `GPU=auto` DX12 smoke + ZZZ + HSR dari `/tmp`**

Run:
- `bash scripts/package-release.sh --no-fetch && (cd dist && sha256sum -c *.sha256)`
- Ekstrak ke `/tmp/verify_hw_dist/`.
- Jalankan `.../dolphin-shadow doctor` → verifikasi exit `0`, menampilkan distro asli, CPU/RAM asli, daftar GPU Vulkan, audio backend aktif.
- Jalankan `.../dolphin-shadow --no-profile GPU=auto PREFIX=/tmp/verify_hw_dx12 <abs>/dx12_smoke.exe` → verifikasi `PASS: dx12-smoke-present`, `vkQueuePresentKHR`, exit `0`.
- Jalankan ZZZ (`PROFILE=zzz`) & HSR (`PROFILE=hsr`) pada prefix kosong → verifikasi `scm=0` (ZZZ), `crash=0`, `miss=0`, `vkQueuePresentKHR`, dan verifikasi visual screenshot lewat `read_file`.

- [ ] **Step 3: Bersih-bersih direktori uji sementara & verifikasi integritas**

Run:
```bash
rm -rf /tmp/verify_hw_dist /tmp/verify_hw_dx12 /tmp/verify_hw_zzz /tmp/verify_hw_hsr \
  && sha256sum /tmp/hsr_live/user_registry.bin \
  && file target/release/dolphin-shadow | grep -q "with debug_info" \
  && git status -sb
```
Expected: SHA-256 `/tmp/hsr_live/user_registry.bin` tepat `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`, dev debuginfo utuh, working tree bersih.
