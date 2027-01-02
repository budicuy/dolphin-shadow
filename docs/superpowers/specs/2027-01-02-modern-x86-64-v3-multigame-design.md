# Desain Wave 4: Target Modern `x86-64-v3`, Kompatibilitas NVIDIA/AMD/Intel & Distro Modern, serta Arsitektur Modular Multi-Game

- **Tanggal:** 2027-01-02
- **Status:** Approved (disetujui user 2027-01-02 — siap masuk `/writing-plans`)
- **Lingkup Workspace:** `.cargo/config.toml`, `Cargo.toml`, `scripts/package-release.sh`, `.github/workflows/ci-release.yml`, `profiles/`, `docs/`, `AGENTS.md`, `crates/windows-runtime`, `crates/linux-host`, `crates/wayland-runner`
- **Prasyarat Eksekusi:** **Dijalankan secara berurutan tepat SETELAH Wave 3 selesai di-merge ke `main`**; mematuhi penuh `AGENTS.md` (`#![no_std]` di 4 crate inti, zero `#[allow]`, zero `.unwrap()`/`.expect()`, header copyright resmi, batas `<= 1.000` baris produksi / `<= 1.200` total, nol label historis `wave*`/`dolphin`/`shadow` di `crates/`, lulus Miri pada `portable-executable` & `windows-runtime`).

---

## 1. Tujuan & Latar Belakang (*Intent & Why*)

Target pengguna proyek ini secara eksplisit adalah **hardware modern `x86-64-v3`** (Intel Haswell/Gen-4+ dan AMD Zen/Excavator+, GPU NVIDIA / AMD RADV / Intel ANV) di atas **distro Linux modern populer** (Arch/CachyOS/EndeavourOS, Fedora 41+/Nobara/Bazzite, Ubuntu 24.04+/Pop!_OS/PikaOS, openSUSE Tumbleweed, SteamOS, NixOS dengan kernel modern `/dev/ntsync`, Wayland, PipeWire, dan Vulkan 1.3+). Distro dan CPU lama bukan target dukungan.

Audit codebase saat ini menemukan tiga celah utama:
1. **Build belum menargetkan `x86-64-v3`:** Belum ada `.cargo/config.toml` sehingga seluruh crate dikompilasi untuk target baseline `x86-64` tahun 2003 (SSE2 saja, tanpa AVX2/BMI1/BMI2/FMA/LZCNT/POPCNT/MOVBE), `package-release.sh` belum menandai target `x86_64-v3`, dan `dolphin-shadow doctor` belum memeriksa maupun melaporkan level ISA `x86-64-v3` serta status `FSGSBASE`.
2. **Celah kompatibilitas GPU NVIDIA / AMD RADV / Intel ANV & Hybrid Multi-GPU:**
   - `filter_sdr_a2b10g10r10` di `crates/wayland-runner/src/backend/vulkan/surface_formats.rs` menyembunyikan format SDR >8-bit secara **tanpa syarat** (padahal bug tersebut hanya terjadi saat `DXVK_HUD` aktif; review item #15). Saat `DXVK_HUD` tidak aktif, monitor 10-bit di RADV/ANV/NVIDIA seharusnya tetap menerima format 10-bit.
   - `RAW_GET_SURFACE_FORMATS{,2}` di `crates/wayland-runner/src/backend/vulkan/bridge.rs:182-183` memakai 1 slot global `AtomicUsize` (berisiko bentrok pada sistem hybrid multi-GPU atau multi-`VkInstance`; review item #18).
   - `doctor.rs` belum memverifikasi ekstensi `VK_EXT_graphics_pipeline_library` (GPL — krusial untuk mencegah stutter kompilasi shader di NVIDIA/RADV/ANV) maupun melaporkan vendor/driver GPU terpilih secara jelas.
   - Env cache shader untuk NVIDIA dan Mesa (RADV/ANV) masih tercampur di dalam fungsi `run()` raksasa di `wayland-runner/src/main.rs`.
3. **File campur aduk & friksi saat menambah game baru:**
   - 2 file produksi sudah melampaui hard cap 1.000 baris produksi `AGENTS.md` §10 (`crates/linux-host/src/win32/ws2_32/mod.rs` **1.062 baris produksi** & `crates/wayland-runner/src/backend/wayland/pointer_constraints.rs` **1.017 baris produksi**), plus 3 file besar yang mencampur tanggung jawab: `crates/wayland-runner/src/cli.rs` (1.114 total / 625 prod), `crates/linux-host/src/win32/export_tables.rs` (1.003 total / 979 prod), dan `crates/wayland-runner/src/main.rs` (`run()` ~400 baris).
   - `profiles/*.conf` (`ProfileConfig`) belum mendukung key deklaratif `env = KEY=VALUE`, sehingga menambah game baru yang butuh 1–2 variabel DXVK/vkd3d/engine masih memaksa perubahan kode Rust, dan test validasi profil repo yang ada (`profile_repo_shipped_conf_files_parse_cleanly` di `profile.rs:554-575`) belum menegakkan asersi `match_exe` non-kosong & validitas ID.

**Tujuan utama Wave 4:**
1. Mengaktifkan target kompilasi modern **`x86-64-v3`** secara bersih di seluruh workspace (terverifikasi tetap lulus Miri!) disertai deteksi CPU `x86-64-v3` + `FSGSBASE` di `doctor`.
2. Memastikan seluruh fitur runtime yang ada bekerja konsisten di **GPU NVIDIA, AMD (RADV), dan Intel (ANV)** (termasuk laptop hybrid multi-GPU) serta **distro Linux modern populer**.
3. Memecah modul yang campur aduk (`cli.rs`, `main.rs`, `export_tables.rs`) hingga jauh di bawah batas `AGENTS.md` dan menyederhanakan alur penambahan game baru lewat `profiles/*.conf` deklaratif (`env = KEY=VAL`), validasi otomatis, template, dan panduan singkat.

---

## 2. Goals, Non-Goals, & Anti-Goals

### Goals
- **Target Build `x86-64-v3`:** `.cargo/config.toml` menetapkan `-C target-cpu=x86-64-v3` untuk `x86_64-unknown-linux-gnu`; `scripts/package-release.sh` menghasilkan arsip `dolphin-shadow-<ver>-linux-x86_64-v3.tar.zst` dan mencatat `CPU_TARGET=x86-64-v3` pada file `version`.
- **Kompatibilitas CPU Intel & AMD `x86-64-v3`:** Pertahankan penuh cek runtime `AT_HWCAP2` untuk `FSGSBASE` (agar AMD Ryzen Zen 2 yang `x86-64-v3` tanpa `FSGSBASE` tetap jalan aman bersama Intel Haswell+ & AMD Zen 3/4/5), serta tampilkan status ISA `x86-64-v3` + `FSGSBASE` di `dolphin-shadow doctor`.
- **Kompatibilitas GPU NVIDIA + AMD RADV + Intel ANV:**
  - Gate `filter_sdr_a2b10g10r10` hanya ketika `DXVK_HUD` diset non-kosong (review #15).
  - Ubah penyimpanan `RAW_GET_SURFACE_FORMATS{,2}` menjadi dispatch per-`VkInstance` via pemetaan `physical_device -> instance` (review #18).
  - Pastikan env default cache shader NVIDIA (`__GL_SHADER_DISK_CACHE*`) & Mesa RADV/ANV (`MESA_SHADER_CACHE_MAX_SIZE=10G`, `MESA_SHADER_CACHE_DISABLE=false`) terpusat di modul `launch_env.rs` tanpa menimpa override eksplisit user (`VK_ICD_FILENAMES`, `VK_DRIVER_FILES`, `GPU=...`, dll.).
  - Perkuat `doctor.rs`: cek `cpu` (`x86-64-v3`), laporkan vendor GPU (`nvidia`/`amd`/`intel`), cek `VK_EXT_graphics_pipeline_library` (GPL) pada GPU terpilih, dan cek ketersediaan bundle 10 PE DLL Wine 10.0 + DXVK + vkd3d-proton.
- **Fokus Distro Linux Modern Populer:** Pastikan deteksi `distro_info.rs`, hint `doctor`, path font (`prefix_materializer.rs`, `canvas_font.rs`), dan SONAME pustaka (`libssl.so.3`, `libcrypto.so.3`, `libwayland-client.so.0`, `libvulkan.so.1`, `libpipewire-0.3.so.0`, `libxkbcommon.so.0`, `libfreetype.so.6`, `libpng16.so.16`) bersih dan terverifikasi untuk Arch/CachyOS/EndeavourOS, Fedora 41+/Nobara/Bazzite, Ubuntu 24.04+/Pop!_OS/PikaOS, openSUSE Tumbleweed, SteamOS, dan NixOS — tanpa beban kompatibilitas distro/kernel kuno.
- **Arsitektur Modular & Onboarding Game Baru:**
  - Pecah `wayland-runner/src/cli.rs` → `cli/{mod.rs, args.rs, prefix_env.rs, tests.rs}`.
  - Ekstrak `wayland-runner/src/launch_env.rs` dari `main.rs`.
  - Pecah `linux-host/src/win32/export_tables.rs` → `export_tables/{mod.rs, ntdll_ws2.rs, win32_tables.rs}`.
  - Tambah dukungan `env = KEY=VALUE` (multi-baris, non-overwriting bila sudah diset user) di `ProfileConfig` (`profiles/*.conf`), test otomatis yang mem-parse & memvalidasi seluruh file `profiles/*.conf` di repo, file contoh `profiles/TEMPLATE.conf.example`, dan panduan ringkas `docs/adding-a-new-game.md`.

### Non-Goals
- **TIDAK** mendukung CPU pre-`x86-64-v3` (mis. Intel Ivy Bridge/Sandy Bridge ke bawah atau AMD FX/Bulldozer), distro EOL/lama (Ubuntu 20.04, Debian 11, OpenSSL 1.1), X11, maupun kernel tanpa `/dev/ntsync`.
- **TIDAK** menulis intrinsik SIMD AVX2 `unsafe` manual (`core::arch::x86_64::_mm256_*`) — mengandalkan auto-vectorization LLVM dari `-C target-cpu=x86-64-v3` pada loop Rust aman (`chunks_exact(4)`).
- **TIDAK** melakukan pemisahan blok `#[cfg(test)]` massal atau optimasi profil ukuran binary LTO/strip (itu lingkup khusus **Wave 5**).
- **TIDAK** mengklaim pengujian fisik langsung pada GPU AMD/Intel lokal (host pengembangan hanya memiliki NVIDIA); jalur RADV/ANV diverifikasi melalui unit test deterministik (mock `VkPhysicalDeviceProperties`/extension list/env matrix) dan audit kepatuhan kontrak Vulkan/Mesa/Wayland.

### Anti-Goals
- Mengasumsikan `FSGSBASE` selalu aktif hanya karena targetnya `x86-64-v3` (itu akan menyebabkan `SIGILL` di AMD Ryzen Zen 2!).
- Mengubah atau menghapus shader cache milik user (`~/.cache/nvidia/GLCache`, `drive_c/dxvk_cache`, `~/.cache/mesa_shader_cache*`).
- Merusak `cargo +nightly miri test -p portable-executable -p windows-runtime` gara-gara konfigurasi `.cargo/config.toml` (sudah diverifikasi pra-desain bahwa `-C target-cpu=x86-64-v3` lulus bersih di Miri!).
- Memasukkan nama game tertentu ke dalam `crates/` (aturan permanen `AGENTS.md` §10 — konfigurasi spesifik game hanya boleh hidup di `profiles/*.conf` dan dokumentasi).

---

## 3. Pendekatan yang Dipertimbangkan (*Approaches*)

1. **Pendekatan 1 (Dipilih User): Paket Lengkap `x86-64-v3` + Hardening NVIDIA/RADV/ANV & Distro Modern + Pemecahan Modul & Profil Deklaratif**
   - Mengaktifkan `-C target-cpu=x86-64-v3` via `.cargo/config.toml`, menutup celah Vulkan #15/#18 & check `x86-64-v3`/GPL di `doctor`, merapikan env shader cache lintas-vendor, memecah 3 modul besar (`cli.rs`, `main.rs`, `export_tables.rs`), dan menambahkan `env = KEY=VAL` + validasi otomatis di `profiles/*.conf`.
   - **Trade-off:** Cakupan menyentuh build, Vulkan, `doctor`, profil, dan struktur 3 modul, tetapi nol dependency baru, 0 tambahan `unsafe` SIMD manual, dan langsung memudahkan maintenance game baru.
2. **Pendekatan 2 (Ditolak): Fokus `x86-64-v3` & GPU/Distro Saja (Tanpa Pemecahan Modul & Profil Deklaratif)**
   - Tidak memecah `cli.rs`/`export_tables.rs`/`main.rs` dan tidak menambah `env = KEY=VAL` di `ProfileConfig`.
   - **Alasan ditolak:** Meninggalkan file inti melampaui hard cap `AGENTS.md` (1.114 & 1.003 baris) dan tetap menyulitkan penambahan game baru.
3. **Pendekatan 3 (Ditolak): Pendekatan 1 + Intrinsik AVX2 Manual (`core::arch::x86_64`)**
   - Menulis kernel AVX2 manual di `canvas_ops.rs` dan `overlay_ipc/consumer.rs`.
   - **Alasan ditolak:** Menambah blok `unsafe` baru yang berlawanan dengan tujuan Wave 3, padahal auto-vectorization LLVM dengan `target-cpu=x86-64-v3` sudah membangkitkan AVX2 secara aman.

---

## 4. Rancangan Detail

### 4.1 Build `x86-64-v3` & Deteksi Fitur CPU
1. **`.cargo/config.toml` (Baru, di-commit ke root repo — tanpa linker lokal `mold`/`clang` agar portabel di semua mesin & CI!):**
   ```toml
   [target.x86_64-unknown-linux-gnu]
   rustflags = ["-C", "target-cpu=x86-64-v3"]
   ```
   - Diverifikasi bekerja bersih untuk `cargo build --release`, `cargo test`, `cargo clippy --workspace --all-targets -- -D warnings`, `executable-runner` (`-static`), dan `cargo +nightly miri test -p portable-executable -p windows-runtime`.
   - *(Keputusan desainer: pengaturan LTO/strip/size binary diletakkan di Wave 5 agar Wave 4 fokus murni ke arsitektur ISA `x86-64-v3` & kompatibilitas.)*
2. **`scripts/package-release.sh` & `.github/workflows/ci-release.yml`:**
   - Di `scripts/package-release.sh`: ubah `PKG_NAME` menjadi `dolphin-shadow-${RELEASE_VERSION}-linux-x86_64-v3` dan tulis `CPU_TARGET=x86-64-v3` ke dalam `${STAGE}/version`.
   - Di `.github/workflows/ci-release.yml` (job `package-release`, baris 163, 196–218): perbarui nama job (`Package Tarball (linux-x86_64-v3)`) dan nama artifact (`dolphin-shadow-linux-x86_64-v3`), serta tambahkan verifikasi `grep -q "^CPU_TARGET=x86-64-v3$" "${PKG_DIR}/version"` dan keberadaan seluruh 10 PE DLL `lib/wine-runtime/*.dll` di dalam tarball.
   - Pastikan pemeriksaan 10 PE DLL Wine 10.0 (`WINE_RUNTIME_SHA256` di `scripts/fetch-graphics-dlls.sh`) tetap utuh (review item #19: dokumentasikan perintah verifikasi online `bash scripts/fetch-graphics-dlls.sh --force` sebelum rilis publik).
3. **Pemeriksaan CPU `x86-64-v3` + `FSGSBASE` (`windows-runtime/src/core/hw_topology.rs` & `linux-host/src/platform/hw_info.rs`):**
   - Tambahkan fungsi pure `#![no_std]` di `windows-runtime/src/core/hw_topology.rs`: `pub struct CpuIsaProfile { pub x86_64_v3: bool, pub missing_v3_flags: SmallVec<[&'static str; 16]> }` + `pub fn evaluate_x86_64_v3_flags(cpuinfo_flags_line: &str) -> CpuIsaProfile` yang memeriksa himpunan flag psABI `x86-64-v3` nyata di Linux `/proc/cpuinfo` *(keputusan desainer — **tanpa `osxsave`** karena kernel Linux menghilangkan `osxsave` dari `/proc/cpuinfo` sejak Linux 4.6)*:
     - Wajib x86-64-v2: `cx16`, `lahf_lm`, `pni`, `popcnt`, `sse4_1`, `sse4_2`, `ssse3`.
     - Wajib x86-64-v3: `avx`, `avx2`, `bmi1`, `bmi2`, `f16c`, `fma`, `movbe`, `xsave`, serta **`abm` ATAU `lzcnt`** (karena AMD/Intel melaporkan token berbeda untuk instruksi LZCNT).
   - Untuk status `fsgsbase=yes/no` di `doctor`: ekspor helper `pub fn host_fsgsbase_enabled() -> bool` dari `linux_host::platform::hw_info` (membaca hasil probe **`AT_HWCAP2 & HWCAP2_FSGSBASE`** dari `teb_peb`, bukan sekadar bit hardware `/proc/cpuinfo`) agar laporan `doctor` mencerminkan apakah userspace `rdfsbase`/`rdgsbase` benar-benar diaktifkan oleh kernel (akurat meski boot dengan `nofsgsbase` atau container terbatas).
   - Cek runtime `AT_HWCAP2` di `linux-host/src/runtime/thread/teb_peb.rs` **tetap dipertahankan penuh** (tidak pernah mengasumsikan `FSGSBASE` selalu ada di `x86-64-v3`).

### 4.2 Kompatibilitas GPU NVIDIA / AMD RADV / Intel ANV & Distro Modern
1. **Perbaikan Vulkan Surface Format Filter (`crates/wayland-runner/src/backend/vulkan/surface_formats.rs`, review #15):**
   - Faktorisasi ke fungsi pure `fn should_filter_sdr_for_hud_env(val: Option<&str>) -> bool` (`val.is_some_and(|v| !v.trim().is_empty() && v.trim() != "0")`) + `fn filter_sdr_formats_if_needed(..., enabled: bool)` agar 100% dapat diuji dalam 1 proses test untuk kedua kondisi OFF dan ON; panggilan runtime mem-cache `should_filter_sdr_for_hud_env(std::env::var("DXVK_HUD").ok().as_deref())` via `OnceLock<bool>`.
   - Ketika `DXVK_HUD` mati, seluruh format 10-bit SDR & HDR10 diteruskan utuh ke DXVK/vkd3d di NVIDIA, AMD RADV, dan Intel ANV!
2. **Dispatch Per-Instance Vulkan (`crates/wayland-runner/src/backend/vulkan/{bridge.rs, surface_formats.rs}`, review #18):**
   - Ganti **4** slot global instance/physical-device-level di `bridge.rs` (`RAW_CREATE_WAYLAND_SURFACE`, `RAW_WAYLAND_PRESENT_SUPPORT`, `RAW_GET_SURFACE_FORMATS`, `RAW_GET_SURFACE_FORMATS2`) dengan satu tabel terproteksi `Mutex<InstanceDispatchTable>`:
     - `by_instance: HashMap<u64, InstanceProcs>` (diisi pada **kedua** tempat: `vk_create_instance` baris 441–449 **dan** `vk_get_instance_proc_addr`, serta menyimpan/meresolusi pointer `vkDestroyInstance` asli host sebelum memanggil host & membersihkan entry saat intercept `vkDestroyInstance` agar handle reuse tidak basi).
     - `phys_to_instance: HashMap<u64, u64>` (diisi saat `vkEnumeratePhysicalDevices(instance, ...)` untuk setiap `VkPhysicalDevice` yang dikembalikan dan dibersihkan saat `vkDestroyInstance`).
     - `fallback_procs: InstanceProcs` (entry terakhir yang valid bila pemanggil memanggil query tanpa enumerasi ulang).
   - *(Keputusan desainer: **kedua** slot hot-path `VkQueue` 60–240 FPS yaitu `RAW_INST_QUEUE_PRESENT` dan `RAW_DEV_QUEUE_PRESENT` **tetap lock-free `AtomicUsize`** — karena `vkQueuePresentKHR(queue, ...)` hanya menerima `VkQueue` dan tidak boleh mengambil `Mutex` per-frame — dan tabel global `thunks.rs` / `scripts/gen_vulkan_thunks.py` tetap di luar lingkup Wave 4.)*
   - Tambahkan pula helper 5-baris `unsafe fn vk_instance_proc<F: Copy>(vk, instance, name)` di `vulkan/bridge.rs` dengan `const { size_of::<F>() == size_of::<*mut c_void>() }` agar seluruh lookup Vulkan baru (Wave 4 `gpu_select.rs`) konsisten secara gaya dengan `DynamicLibrary::symbol_as` dari Wave 3.
3. **Env Shader Cache, Precedence, & Vendor GPU (`crates/wayland-runner/src/launch_env.rs`):**
   - Ekstrak konfigurasi env peluncuran dari `main.rs` ke `launch_env.rs` dengan fungsi pure yang mudah diuji. **Wajib dipanggil secara ketat dalam urutan single-thread sebelum thread apa pun dimulai (`debug::init_from_env()` → `launch_env::apply()` → `PeerServerGuard::start()`)** agar seluruh `std::env::set_var` aman di Rust Edition 2024, dan menerapkan `ProfileConfig.env` + default cache shader NVIDIA/Mesa di **kedua** mode `ThinPrefix` maupun `FlatLegacy` (bukan hanya di dalam `if let Some(pfx)`).
   - Mengikuti **urutan prioritas tegas (tertinggi → terendah)** *(keputusan desainer)*:
     1. **User shell environment** (selalu menang, termasuk `DXVK_HUD`, `GPU`, `VK_ICD_FILENAMES`, `VK_DRIVER_FILES`, `MESA_VK_DEVICE_SELECT`, `RADV_PERFTEST`, `DEBUG_INFO=1`).
     2. **Invarian senyap Wave 1 (`debug::init_from_env()`)**: `DXVK_LOG_LEVEL`, `VKD3D_DEBUG`, `VKD3D_SHADER_DEBUG` — dilarang diset oleh `profiles/*.conf` sehingga profil game tidak pernah bisa merusak jaminan 0-byte `stderr` default Wave 1!
     3. **`ProfileConfig.env`** dari `profiles/*.conf` (dapat meng-override default cache shader seperti `MESA_SHADER_CACHE_MAX_SIZE=20G` atau menyetel var DXVK/vkd3d/engine seperti `VKD3D_CONFIG=...`, selama belum diset user di shell).
     4. **Default hardware `launch_env.rs`** (hanya bila belum diset oleh shell maupun profil):
        - **NVIDIA:** `__GL_SHADER_DISK_CACHE=1`, `__GL_SHADER_DISK_CACHE_SKIP_CLEANUP=1`, `__GL_SHADER_DISK_CACHE_SIZE=10737418240`.
        - **AMD RADV & Intel ANV (Mesa modern):** `MESA_SHADER_CACHE_MAX_SIZE=10G`, `MESA_SHADER_CACHE_DISABLE=false`.
        - **DXVK/vkd3d (`ThinPrefix`):** `DXVK_STATE_CACHE_PATH`, `DXVK_SHADER_CACHE_PATH` (per prefix, tetap menjaga cache eksisting tanpa pernah menghapusnya).
4. **Peningkatan `dolphin-shadow doctor` (`crates/wayland-runner/src/doctor.rs`, `backend/vulkan/gpu_select.rs`, & `windows-runtime/src/core/gpu_select.rs`):**
   - Tambah pemeriksaan `cpu-isa`: `Ok` bila `x86-64-v3` terpenuhi (menampilkan `x86-64-v3 ok, fsgsbase=yes/no` berbasis `AT_HWCAP2`), `Fail` bila CPU di bawah `x86-64-v3`.
   - Perkaya pemeriksaan `vulkan` dengan **deteksi ICD driver nyata** *(keputusan desainer)*:
     - Tambahkan `GpuDriverId` (memetakan `VkDriverId` resmi Vulkan 1.2: `MesaRadv`, `AmdOpenSource` / AMDVLK, `AmdProprietary`, `NvidiaProprietary`, `MesaNvk`, `IntelOpenSourceMesa` / ANV, `MesaLlvmpipe`, `Other`) di `windows-runtime/src/core/gpu_select.rs`.
     - Pada `backend/vulkan/gpu_select.rs`, definisikan struct ABI fixed-width `#[repr(C)] VkPhysicalDeviceProperties2` & `VkPhysicalDeviceDriverProperties` (lengkap dengan compile-time `size_of!`/`offset_of!` asserts sesuai `AGENTS.md` §7) dan query via `vkGetPhysicalDeviceProperties2` pada GPU Vulkan >= 1.2 (dengan fallback bersih ke PCI `GpuVendor` bila `< 1.2`). Ini membedakan langsung `RADV` vs `AMDVLK` dan `NVIDIA` vs `NVK` vs `ANV` vs `llvmpipe`!
     - Query `vkEnumerateDeviceExtensionProperties` pada GPU terpilih untuk mengecek `VK_EXT_graphics_pipeline_library` (GPL): tampilkan `gpl=yes` atau `Warn` bila GPL tidak tersedia (penting untuk mencegah stutter shader di DXVK).
   - Perkuat fungsi **`check_graphics_dlls`** (`doctor.rs:403`, yang saat ini baru memeriksa 2/4 DXVK dan 2/10 `wine-runtime`): tingkatkan agar memverifikasi kelengkapan seluruh 4 DXVK DLL, 2 vkd3d-proton DLL, dan seluruh 10 PE DLL `wine-runtime/` (`vcruntime140*`, `msvcp140*`, `concrt140`, `xaudio2_9`, `comctl32`, `riched20`, `msftedit`).
   - Pastikan `distro_info.rs` fokus ke distro modern populer (`Arch/CachyOS/EndeavourOS`, `Fedora 41+/Nobara`, `Fedora Immutable/Bazzite`, `SteamOS`, `Ubuntu 24.04+/Pop!_OS/PikaOS/Debian Sid+`, `openSUSE Tumbleweed`, `NixOS`) dengan hint paket modern (Mesa RADV/ANV, NVIDIA, PipeWire, kernel >= 6.14 NTSync).

### 4.3 Pemecahan Modul Campur Aduk & Kemudahan Menambah Game Baru
1. **Pemecahan 5 Modul Besar/Oversized (memastikan 0 file non-generated melebihi 1.000 baris produksi sesuai `AGENTS.md` §10):**
   - `crates/wayland-runner/src/cli.rs` (1.114 total / 625 prod) → folder `crates/wayland-runner/src/cli/`:
     - `mod.rs`: re-export publik & konstanta `USAGE`.
     - `args.rs`: `ParsedRunArgs` & `parse_run_args`.
     - `prefix_env.rs`: `resolve_prefix_path`, `resolve_auto_drive_d_flag`, `prepare_dxvk_state_cache_windows_path`, `build_steam_shim_launch_plan`, `resolve_ipc_root`, `IpcTempDirGuard`, `merge_default_guest_args`, quoting cmdline Windows.
     - `tests.rs`: seluruh unit test CLI (~490 baris).
   - `crates/wayland-runner/src/launch_env.rs` (Baru, ~200–300 baris):
     - Ekstrak setup profil + penggabungan `CompatOptions` + konfigurasi env GPU/shader/DXVK/vkd3d/profil dari `main.rs`, sehingga `main.rs` turun ke ~250–300 baris orkestrasi yang jernih.
   - `crates/linux-host/src/win32/export_tables.rs` (1.003 total / 979 prod) → folder `crates/linux-host/src/win32/export_tables/`:
     - `mod.rs`: orkestrasi `export_specs_for_builtin` & helper publik.
     - `ntdll_ws2.rs`: `NTDLL_USER_EXPORTS`, `WS2_32_BSD_ORDINALS`, dan tabel inti NT/Winsock.
     - `win32_tables.rs`: tabel ekspor DLL Win32 lainnya (`kernel32`, `advapi32`, `msvcrt`, `shell32`, dll.).
   - `crates/linux-host/src/win32/ws2_32/mod.rs` (**1.062 baris produksi** — sudah melewati hard cap 1.000) → ekstrak konstanta/layout ABI Winsock & helper resolusi/gate ke sub-modul `ws2_32/abi.rs` agar `ws2_32/mod.rs` turun di bawah ~650 baris.
   - `crates/wayland-runner/src/backend/wayland/pointer_constraints.rs` (**1.017 baris produksi** — sudah melewati hard cap 1.000) → ekstrak clipboard/display-pump step ke sub-modul `wayland/display_pump.rs` agar keduanya <= 600 baris.
   - Perbarui peta direktori kanonik di `AGENTS.md` §10 untuk mencantumkan `export_tables/`, `cli/`, dan `launch_env.rs`.
2. **Ekstensi Profil Deklaratif (`profiles/*.conf`) untuk Tambah Game Baru Tanpa Edit Rust:**
   - Tambahkan field `pub(crate) env: Vec<(String, String)>` pada `ProfileConfig` di `crates/wayland-runner/src/profile.rs`:
     - Sintaks di `.conf`: `env = KEY=VALUE` (boleh muncul berkali-kali; key divalidasi non-kosong & ASCII `[A-Za-z0-9_]`).
     - **Denylist ketat ditolak langsung saat parse (`parse_profile_conf` mengembalikan `Err(...)`, sekaligus diverifikasi ulang di `launch_env.rs`):** seluruh prefix `LD_*`, `WIN64_*`, `XDG_*`, plus `DEBUG_INFO`, `DXVK_LOG_LEVEL`, `VKD3D_DEBUG`, `VKD3D_SHADER_DEBUG`, `PROFILE`, `PREFIX`, `GPU`, `WINEPREFIX`, `STEAM_COMPAT_DATA_PATH`, `BLOCK_FIRST_REQ`, `STUB_WINTRUST`, `COMPAT_BUILTIN_DOS_STUB`, `ELEVATED_TOKEN`, `PATH`, `HOME`, `WAYLAND_DISPLAY`.
     - Diterapkan baik ke host `std::env` (untuk DXVK/vkd3d/Mesa/NVIDIA driver) maupun ke env guest (`linux_host::win32::kernel32::set_env_value`) sebelum thread guest dimulai, hanya bila belum diset user di shell.
   - **Perluasan Unit Test Validasi Profil Repo:** perluas test eksisting **`profile_repo_shipped_conf_files_parse_cleanly`** (`profile.rs:554-575`) agar juga memastikan jumlah file `>= 3`, setiap file punya `match_exe` non-kosong, dan `profile_id` valid!
   - **Template & Panduan Tambah Game Baru:**
     - `profiles/TEMPLATE.conf.example`: contoh profil berdokumentasi lengkap untuk semua key (`match_exe`, `default_args`, `env`, `driver_mode`, `stub_wintrust`, `compat_builtin_dos_stub`, `elevated_token`, `use_steam_shim`, `disabled_exes`, `system32_override_dlls`, `virtual_files`).
     - `docs/adding-a-new-game.md`: panduan praktis 5 langkah (1. `dolphin-shadow doctor`, 2. `dolphin-shadow inspect <game.exe>`, 3. Uji jalan dengan `DEBUG_INFO=1`, 4. Buat `profiles/<game>.conf` dari template, 5. Checklist bila perlu menambah simbol/DLL baru sesuai `AGENTS.md` §10).

---

## 5. Strategi Pengujian & Verifikasi (TDD + Gate `AGENTS.md`)

1. **Unit Tests (TDD RED → GREEN):**
   - **`windows-runtime` (WAJIB lulus Miri dengan `-C target-cpu=x86-64-v3`!):**
     - `hw_topology_evaluates_x86_64_v3_flags_across_intel_amd_and_legacy` (uji Intel Haswell+, AMD dengan `abm` tanpa `lzcnt`, CPU pre-v3 tanpa `avx2`/`bmi2`/`cx16` → `false` + daftar flag kurang; memastikan tidak membutuhkan `osxsave` yang absen di Linux `/proc/cpuinfo`).
     - `gpu_select_maps_vk_driver_id_for_radv_amdvlk_nvidia_nvk_anv_and_llvmpipe`.
   - **`wayland-runner`:**
     - `vulkan_surface_formats_filters_only_when_dxvk_hud_enabled` (saat `DXVK_HUD` mati, `A2B10G10R10_UNORM_PACK32` tetap utuh; saat `DXVK_HUD=fps`, difilter ke 8-bit SDR sementara HDR10 tetap utuh).
     - `vulkan_instance_dispatch_isolates_multiple_instances_and_evicts_on_destroy` (2 `VkInstance` dengan `VkPhysicalDevice` berbeda memanggil proc pointer masing-masing, lalu dibersihkan pada `vkDestroyInstance`).
     - `launch_env_respects_shell_debug_profile_and_hardware_precedence` (uji urutan prioritas: user shell > Wave 1 debug > `ProfileConfig.env` > default NVIDIA/Mesa RADV/ANV).
     - `profile_parser_parses_multiple_env_entries_and_rejects_invalid_or_forbidden_keys` (termasuk menolak `LD_*`, `WIN64_*`, `DEBUG_INFO`, `DXVK_LOG_LEVEL`, `VKD3D_DEBUG`).
     - `profile_repo_shipped_conf_files_parse_cleanly` (diperluas untuk memvalidasi `count >= 3`, `match_exe` non-kosong, dan `profile_id` valid pada seluruh `profiles/*.conf`).
     - `doctor_reports_cpu_v3_hwcap_fsgsbase_icd_driver_gpl_and_wine_runtime_bundle`.
2. **Gerbang Wajib `AGENTS.md` (dengan `.cargo/config.toml` `x86-64-v3` aktif):**
   - `cargo clippy --workspace --all-targets -- -D warnings` = 0 warnings.
   - `cargo +nightly miri test -p portable-executable -p windows-runtime` = PASS penuh.
   - Seluruh unit & integration test workspace lulus (`wayland-runner -- --test-threads=1`).
   - Audit ukuran file: 0 file non-generated di seluruh workspace melebihi 1.000 baris produksi (memastikan `cli/`, `main.rs`, `export_tables/`, `ws2_32/mod.rs`, `pointer_constraints.rs` semua jauh di bawah batas).
3. **Verifikasi Packaging & Live Game:**
   - `bash scripts/package-release.sh --no-fetch` menghasilkan `dist/dolphin-shadow-*-linux-x86_64-v3.tar.zst` + `.sha256` valid + `version` berisi `CPU_TARGET=x86-64-v3`.
   - `target/release/dolphin-shadow doctor` menampilkan `cpu-isa` (`x86-64-v3`), `vulkan` (vendor + `gpl=yes`), dan `wine-runtime` bundle status `0 fail`.
   - Smoke test live: `dx12_smoke.exe`, WuWa DX11 (dengan & tanpa `DXVK_HUD`), WuWa DX12, HSR, ZZZ lulus bersih tanpa regresi.

---

## 6. Keputusan yang Ditinggalkan ke Builder (Implementer)
- Detail format teks output 1 baris untuk `cpu-isa` dan `gpl=yes/no` di `doctor.rs` selama tetap rapi sejajar dengan kolom `doctor` yang ada dan seluruh test `doctor` lulus.
- Penentuan apakah daftar `BUNDLED_SIDECAR_DLLS` (dari Wave 2) ikut dipakai ulang oleh `doctor.rs` untuk memeriksa keberadaan 10 PE DLL `wine-runtime/` agar tidak ada duplikasi daftar nama DLL.
- Pilihan urutan split modul (`export_tables/` → `cli/` → `launch_env.rs`) dalam commit terpisah per tahap.
