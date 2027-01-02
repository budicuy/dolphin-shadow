# Desain Lengkap: Kematangan Kompatibilitas Hardware & Distro Linux Modern (`hw_info`, Seleksi GPU Hybrid, Audio Fallback, & `doctor`)

**Tanggal:** 2026-12-31
**Status:** Siap ditinjau & disetujui pengguna (builder check selesai)

## 1. Tujuan & Alasan
`dolphin-shadow` kini sudah mampu menjalankan DX9/DX10/DX11/DX12 (DXVK `v3.2.1` + vkd3d-proton `v3.2`) dari tarball rilis mandiri 6,4 MB dengan profil otomatis (`PROFILE=zzz`, `PROFILE=hsr`). Namun untuk siap digunakan lintas kelas hardware (handheld 4-core/8 GB RAM, laptop hybrid Intel+NVIDIA/AMD iGPU+dGPU, hingga desktop Ryzen/Core 16–32 core/64 GB RAM) pada distro Linux gaming modern, masih ada 4 celah nyata di kode saat ini:

1. **CPU & RAM masih hardcoded (8 core & 16 GB)** di 5 handler Win32/NT (`GetSystemInfo`, `GetNativeSystemInfo`, `GetLogicalProcessorInformationEx`, `GlobalMemoryStatus`, `GlobalMemoryStatusEx`, `NtQuerySystemInformation(0)`), menyebabkan *thread oversubscription* pada handheld 4-core, pemanfaatan CPU terhambat pada 16–32 core, risiko OOM-kill pada RAM 8 GB, serta batasan *texture streaming* pada RAM 32–64 GB.
2. **Pemilihan GPU pada laptop hybrid / multi-GPU belum terkelola:** `vkEnumeratePhysicalDevices` diteruskan mentah dari loader Vulkan, sehingga pada konfigurasi hybrid (iGPU berada di indeks 0 sebelum dGPU, atau `llvmpipe` terpapar) game atau DXVK/vkd3d bisa memilih GPU yang salah, dan pengguna belum punya cara seragam (`GPU=`) untuk memilih GPU.
3. **Audio hanya mendukung PipeWire langsung (`libpipewire-0.3.so.0`):** Bila daemon PipeWire native tidak tersedia atau gagal dibuka, sink langsung jatuh ke `SilentTimer` (bisu total), padahal `libpulse-simple.so.0` (PulseAudio / `pipewire-pulse`) dan `libasound.so.2` (ALSA) umum tersedia di distro Linux.
4. **Belum ada perintah diagnostik lingkungan (`dolphin-shadow doctor`):** Pengguna di berbagai distro modern (Arch/CachyOS/SteamOS, Fedora/Nobara/Bazzite, Ubuntu/Debian/PikaOS, openSUSE Tumbleweed, NixOS, dll.) kesulitan mengetahui akar masalah jika `/dev/ntsync`, `PR_SET_SYSCALL_USER_DISPATCH`, Wayland, Vulkan 1.3, audio, CA cert, font, atau izin `/dev/input` bermasalah.

## 2. Tujuan, Non-Tujuan, & Anti-Tujuan
- **Goals:**
  - **Deteksi CPU & RAM Asli (`crates/linux-host` `#![no_std]` + helper murni di `crates/windows-runtime`):**
    - Membaca jumlah CPU logis aktual dari Linux (`sys_sched_getaffinity` dengan fallback `/sys/devices/system/cpu/online`, clamp aman `1..=64` untuk affinity mask 64-bit Windows group 0) serta total/available RAM & page file aktual (`sys_sysinfo` diperkaya `MemAvailable` dari `/proc/meminfo`).
    - Mengalirkan nilai konsisten ke seluruh sumber CPU & RAM Win32/NT/PEB/KUSER: `GetSystemInfo`, `GetNativeSystemInfo`, `GetLogicalProcessorInformationEx`, `GetProcessAffinityMask`, `GlobalMemoryStatus`, `GlobalMemoryStatusEx`, `NtQuerySystemInformation(0)` (`SystemBasicInformation`), `NtQuerySystemInformation(1)` (`SystemProcessorInformation`), `PEB->NumberOfProcessors` (`image_loader.rs` + `thread/context.rs`), `KUSER_SHARED_DATA+0x3C0` (`ActiveProcessorCount`), dan SMBIOS Type 4 `core_count` (`GetLogicalProcessorInformation` non-Ex tetap memakai stub `ERROR_CALL_NOT_IMPLEMENTED` yang ada — *keputusan desain implementer*).
  - **Seleksi GPU Hybrid/Multi-GPU (`crates/wayland-runner/src/backend/vulkan/` + `cli.rs` + `main.rs`):**
    - Menambahkan konfigurasi `GPU=<spec>` / `--gpu=<spec>` dan env `GPU` (dengan sintaks konsisten seperti `PROFILE=`/`PREFIX=`, diteruskan ke proses anak PE via `--gpu=<spec>`).
    - Mendukung nilai `<spec>`: `auto` (default), `dgpu`, `igpu`, indeks numerik (`0`, `1`, ...), atau substring nama/vendor case-insensitive (`nvidia`, `amd`, `intel`, `rtx 4060`, `radv`, dll.).
    - Pada `auto` (default): mengurutkan `vkEnumeratePhysicalDevices` sehingga `VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU` diprioritaskan di atas `INTEGRATED_GPU`, `VIRTUAL_GPU`, `OTHER`, dan `CPU` (`llvmpipe`) paling akhir — tanpa menyembunyikan perangkat lain.
    - Pada filter eksplisit (`dgpu`, `igpu`, `<index>`, `<substring>`): menyaring daftar physical device (atau memindahkan yang cocok ke posisi 0 dan menyembunyikan yang tidak cocok bila filter eksplisit aktif) sehingga DXVK, vkd3d-proton, maupun aplikasi Vulkan langsung selalu memilih GPU target; bila pengguna sudah menyetel `DXVK_FILTER_DEVICE_NAME` / `VKD3D_FILTER_DEVICE_NAME` tanpa `GPU=`, env tersebut tetap dihormati sepenuhnya.
  - **Rantai Fallback Audio Runtime (`crates/wayland-runner/src/backend/audio/`):**
    - Memperluas backend audio WASAPI dengan urutan fallback `dlopen` (nol dependency link-time baru): **PipeWire** (`libpipewire-0.3.so.0`) → **PulseAudio Simple** (`libpulse-simple.so.0`) → **ALSA PCM** (`libasound.so.2`) → **SilentTimer**.
    - Mendukung env `WIN64_AUDIO_BACKEND=auto|pipewire|pulse|alsa|silent` untuk override deterministik dan pengujian.
  - **Perintah Diagnostik `dolphin-shadow doctor` (`crates/wayland-runner/src/doctor.rs` + parser `/etc/os-release` di `crates/windows-runtime`):**
    - Menginspeksi seluruh prasyarat runtime modern Linux secara non-destruktif dan mencetak laporan rapi `[OK]` / `[WARN]` / `[FAIL]` beserta saran perbaikan 2 lapis: (1) akar masalah universal Linux, (2) saran spesifik keluarga distro hasil deteksi `/etc/os-release` (`ID`, `ID_LIKE`) + penanda immutable (`/run/ostree-booted`, `ID=steamos`).
    - Keluarga distro yang dikenali: `arch` (`pacman`), `fedora` (`dnf`, atau catatan immutable `rpm-ostree` jika `/run/ostree-booted`), `debian` (`apt`), `suse` (`zypper`), `nixos` (`configuration.nix`), dan `unknown` (saran generik Linux tanpa menebak package manager).
    - Exit code: `0` bila tidak ada `[FAIL]` (hanya `[OK]`/`[WARN]`), `1` bila terdapat minimal satu `[FAIL]` kritis.
- **Non-Goals:**
  - Fallback sinkronisasi non-NTSync (Fsync/Esync) untuk kernel Linux `< 6.14` (`AGENTS.md` §8 tetap dipertahankan — target adalah distro Linux modern).
  - Backend display X11 / XWayland (`AGENTS.md` §8 tetap Wayland-only).
  - Build container / cross-sysroot `glibc` versi lama (mis. `cargo-zigbuild` / Debian 11 container) — ditunda ke siklus terpisah bila kelak dibutuhkan untuk distro LTS lawas.
  - Menambah dependency crate eksternal baru di `Cargo.toml`.
- **Anti-Goals:**
  - Gagal startup saat `/proc/meminfo` atau `/sys/devices/system/cpu/online` tidak bisa dibaca di sandbox/container (wajib fallback aman ke syscall `sysinfo`/`sched_getaffinity` lalu default 4 core / 8 GiB, tidak pernah panic).
  - Memecah urutan atau merusak `vkEnumeratePhysicalDevices` saat hanya ada 1 GPU atau saat `pPhysicalDevices == NULL` (query count).
  - Menambahkan `#[allow(...)]`, `.unwrap()`, `.expect()`, melanggar `#![no_std]` di 4 crate inti, atau melewati batas 1.000/1.200 baris file `.rs`.

## 3. Batasan & Kepatuhan Arsitektur (`AGENTS.md`)
- Seluruh 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap `#![no_std]` tanpa `std`/`libc` pada target non-test; logika parser murni (`/proc/meminfo`, `/sys/devices/system/cpu/online`, `/etc/os-release`, klasifikasi & ranking GPU, selector GPU) ditempatkan di `windows-runtime` agar 100% lulus **Miri 0 UB / 0 leak**.
- `crates/wayland-runner/src/cli.rs` saat ini sudah 1.043 baris (total); perubahan di `cli.rs` harus minimal dan tetap jauh di bawah batas 1.200 baris total (atau memindahkan unit test baru ke `doctor.rs`/`gpu_select.rs`).
- Seluruh file `.rs` baru memiliki header baris 1 `// Copyright (c) budicuy by dolphin developer 2026`, komentar Linux kernel-doc, `// SAFETY:` di atas setiap blok `unsafe`, compile-time `size_of`/`offset_of!` assertion pada struct ABI `#[repr(C)]` (`SysinfoLayout`, `VkPhysicalDevicePropertiesHeader`, dll.), nol `#[allow]`, nol `.unwrap()`/`.expect()`.
- `cargo clippy --workspace --all-targets -- -D warnings`, seluruh suite workspace, dan Miri wajib hijau.
- Dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`, `/mnt/SSD_Data/GAME/*`, atau `/tmp/hsr_live/user_registry.bin`.

## 4. Pendekatan yang Dipertimbangkan
1. **Pendekatan A — Runtime Hardware, Seleksi GPU, Audio Fallback, & `doctor` Ramping (Dipilih pengguna):**
   - Menutup keempat celah hardware & distro modern secara murni di Rust (`#![no_std]` + `dlopen`), tanpa dependency baru dan tanpa mengubah `AGENTS.md` §8 (tetap Wayland-only & `/dev/ntsync`-only).
2. **Pendekatan B — Pendekatan A + Portable `glibc` Build Container:**
   - Menambahkan container/sysroot `glibc 2.35` di `scripts/package-release.sh`. Ditolak untuk siklus ini karena target utama adalah distro Linux gaming modern dan menambah beban toolchain build rilis.
3. **Pendekatan C — Minimalis (Tanpa Audio Fallback & Tanpa Reorder Vulkan Bridge):**
   - Hanya mengandalkan env DXVK/vkd3d dan membiarkan audio non-PipeWire bisu. Ditolak karena aplikasi Vulkan langsung tidak ikut tersaring pada laptop hybrid dan sistem PulseAudio/ALSA kehilangan suara.

## 5. Rincian Desain

### 5.1 Deteksi CPU & RAM Asli (`windows-runtime` + `linux-host`)
- **Parser & Helper Murni (`crates/windows-runtime/src/core/hw_topology.rs` — Miri-tested):**
  - `pub struct HostHardwareInfo { pub logical_cpus: u32, pub total_ram_bytes: u64, pub avail_ram_bytes: u64, pub total_swap_bytes: u64, pub free_swap_bytes: u64 }`
  - `pub fn parse_cpu_list_count(text: &str) -> Option<u32>`: mengurai format kernel `/sys/devices/system/cpu/online` (mis. `"0-15"`, `"0,2-3,8-11"`), menghitung total CPU online tanpa duplikasi dan clamp `1..=64`.
  - `pub fn parse_proc_meminfo(text: &str) -> Option<(u64, u64, u64, u64)>`: mengurai `MemTotal`, `MemAvailable` (fallback `MemFree + Buffers + Cached`), `SwapTotal`, `SwapFree` dalam KiB → byte (`checked_mul(1024)`).
  - `pub fn active_processor_mask_for(logical_cpus: u32) -> u64`: untuk `n == 64` mengembalikan `u64::MAX`, untuk `1..=63` mengembalikan `(1u64 << n) - 1`.
- **Syscall & Cache Host (`crates/linux-host/src/platform/syscall/proc.rs` + `crates/linux-host/src/platform/hw_info.rs`):**
  - Tambah syscall Linux x86-64:
    - `SYS_SYSINFO = 99` (`sys_sysinfo() -> Result<SysinfoLayout, Errno>`, struct `#[repr(C)]` 112 byte dengan compile-time `size_of`/`offset_of!` assert dan pengali `mem_unit`).
    - `SYS_SCHED_GETAFFINITY = 204` (`sys_sched_getaffinity_count() -> Result<u32, Errno>`, membaca bitmask `[u64; 16]` 1.024 CPU lalu `count_ones()`).
  - `hw_info::logical_cpu_count() -> u32`: di-cache sekali (`AtomicU32`) memakai prioritas `sys_sched_getaffinity_count()` → `/sys/devices/system/cpu/online` → fallback `4`; di-clamp `1..=64`.
  - `hw_info::query_memory_snapshot() -> MemorySnapshot`: dibaca segar per panggilan (RAM bebas berubah dinamis saat game jalan!) via `sys_sysinfo()` lalu diperkaya `MemAvailable` dari `/proc/meminfo` (karena `sysinfo.freeram` di Linux tidak menghitung page cache yang bisa direklaim, sehingga tampak jauh lebih kecil dari RAM tersedia nyata); fallback aman bila salah satu gagal.
- **Integrasi ke Seluruh Sumber CPU & RAM Win32/NT/PEB/KUSER:**
  - `kernel32/locale_misc.rs` (`win64_get_system_info`, dipakai juga `GetNativeSystemInfo`): isi `number_of_processors` dan `active_processor_mask` dari `hw_info::logical_cpu_count()`.
  - `kernel32/ext_path.rs` (`k32_get_process_affinity_mask`): isi `*proc_mask` & `*sys_mask` dengan `active_processor_mask_for(logical_cpu_count())`.
  - `kernel32/stubs.rs` (`k32_get_logical_processor_information_ex`, `k32_global_memory_status`): ganti konstanta `LOGICAL_CPU_COUNT` dan hardcoded `16 GiB` dengan `hw_info`. (`GetLogicalProcessorInformation` non-Ex tetap stub `ERROR_CALL_NOT_IMPLEMENTED` — *keputusan desain implementer*.)
  - `kernel32/ext_time.rs` (`k32_global_memory_status_ex`): isi `ull_total_phys`, `ull_avail_phys`, `ull_total_page_file` (`total_phys + total_swap`), `ull_avail_page_file`, dan `dw_memory_load` (`((total - avail) * 100 / total)`).
  - `ntdll/system_info.rs`:
    - `NtQuerySystemInformation(0)` (`SystemBasicInformation`): isi `NumberOfPhysicalPages`, `HighestPhysicalPageNumber`, `ActiveProcessorsAffinityMask`, dan `NumberOfProcessors` dari `hw_info`.
    - `NtQuerySystemInformation(1)` (`SystemProcessorInformation`): isi `MaxProcessors` dari `hw_info::logical_cpu_count()`.
    - SMBIOS Type 4 `core_count`: isi dari `hw_info::logical_cpu_count()` (`u8::try_from(...).unwrap_or(64)`).
  - `runtime/image_loader.rs` (`ProcessPeb::allocate(0, cpus)` & `KUSER_SHARED_DATA + 0x3C0` `ActiveProcessorCount`) dan `runtime/thread/context.rs` (`PEB_NUMBER_OF_PROCESSORS_OFFSET`): isi seragam dari `hw_info::logical_cpu_count()`.
  - Perbarui unit test lama di `kernel32/tests/runtime.rs` (termasuk `KUSER_SHARED_DATA+0x3C0`) dan `kernel32/tests/ext_io.rs` (`ActiveProcessorCount`, mask, dan `core_len == cpus * 48`) agar memverifikasi konsistensi dinamis terhadap `hw_info::logical_cpu_count()`.

### 5.2 Pemilihan GPU Hybrid / Multi-GPU (`windows-runtime` + `wayland-runner`)
- **Logika Selektor Murni (`crates/windows-runtime/src/core/gpu_select.rs` — Miri-tested):**
  - `pub enum GpuVendor { Amd, Nvidia, Intel, Other(u32) }` (dari PCI vendor ID: `0x1002`, `0x10DE`, `0x8086`).
  - `pub enum GpuDeviceType { Discrete, Integrated, Virtual, Cpu, Other }` (dipetakan dari `VkPhysicalDeviceType`: `2`, `1`, `3`, `4`, `0`).
  - `pub enum GpuSelector { Auto, DiscreteOnly, IntegratedOnly, Index(usize), NameSubstring(SmallVec<[u8; 64]>) }`
  - `pub fn parse_gpu_selector(spec: &str) -> Result<GpuSelector, ()>`: mengurai `"auto"`, `"dgpu"`/`"discrete"`, `"igpu"`/`"integrated"`, angka non-negatif (`"0"`, `"1"`, ...), atau substring non-kosong (`"nvidia"`, `"amd"`, `"intel"`, `"rx 7800"`, dll.).
  - `pub fn select_and_order_gpus(devices: &[GpuDescriptor], selector: &GpuSelector) -> SmallVec<[usize; 8]>`:
    - `Auto`: mengembalikan semua indeks terurut berdasarkan prioritas `(Discrete > Integrated > Virtual > Other > Cpu)` dengan tie-break indeks asli.
    - `Index(i)`: mengembalikan `[i]` bila `i < devices.len()`, selain itu kosong (caller fallback ke urutan `Auto` + log peringatan jelas).
    - `DiscreteOnly` / `IntegratedOnly` / `NameSubstring(q)`: mengembalikan hanya perangkat yang cocok (terurut prioritas); bila tidak ada yang cocok, caller mencetak `[GPU] warning: ...` dan fallback ke urutan `Auto` agar game tidak crash dengan 0 GPU.
    - Pencocokan `NameSubstring` mencocokkan case-insensitive terhadap `device_name` **dan** label vendor kanonis (`"nvidia"`, `"amd"`, `"intel"`), sehingga `GPU=amd` cocok meski nama device tidak memuat kata `"AMD"` secara eksplisit.
- **CLI & Env (`crates/wayland-runner/src/cli.rs` + `main.rs`):**
  - Tambah dukungan `GPU=<spec>` dan `--gpu=<spec>` di `parse_run_args` (prioritas: CLI `GPU=`/`--gpu=` > env `GPU` > `Auto`).
  - Forward `--gpu=<spec>` ke proses anak PE via `forwarded_flags` (setelah validasi `parse_gpu_selector` gagal cepat pada spec kosong/tidak valid).
  - Pasang konfigurasi selektor ke `backend::vulkan::bridge::set_gpu_selector(...)` sebelum loader PE berjalan.
- **Intercept `vkEnumeratePhysicalDevices` (`crates/wayland-runner/src/backend/vulkan/bridge.rs`):**
  - Intercept `"vkEnumeratePhysicalDevices"` di `override_proc_addr` (dan simpan pointer asli `vkEnumeratePhysicalDevices` + `vkGetPhysicalDeviceProperties` saat `vkCreateInstance` atau lazy per instance via `vkGetInstanceProcAddr`).
  - Saat `pPhysicalDevices == NULL`, kembalikan jumlah perangkat setelah seleksi (`select_and_order_gpus`); saat `pPhysicalDevices != NULL`, tulis handle sesuai urutan/filter hasil seleksi (menghormati kapasitas `*pPhysicalDeviceCount` dan mengembalikan `VK_INCOMPLETE` bila kapasitas caller lebih kecil dari jumlah hasil seleksi, persis sesuai spesifikasi Vulkan).
  - Bila `GPU=` adalah `Auto` dan user menyetel `DXVK_FILTER_DEVICE_NAME` atau `VKD3D_FILTER_DEVICE_NAME`, tetap hanya melakukan pengurutan `Auto` (tidak menyembunyikan perangkat) sehingga filter milik DXVK/vkd3d-proton bekerja normal.
  - Sediakan helper publik `probe_vulkan_gpus() -> Result<VulkanProbeReport, String>` (memakai instance Vulkan sementara tanpa surface, menghancurkannya bersih sebelum kembali) untuk dipakai oleh `dolphin-shadow doctor`.

### 5.3 Rantai Fallback Audio (`crates/wayland-runner/src/backend/audio/`)
- **Pemisahan Modul (menjaga `pipewire.rs` <= 700 baris):**
  - Tambah `crates/wayland-runner/src/backend/audio/fallback.rs` berisi dua backend ringan via `dlopen` (worker thread terpisah yang men-drain `Arc<SpscAudioRing>` stereo/multi-channel `f32` setiap ~10 ms dan menulis ke audio sink):
    1. **PulseAudio Simple (`libpulse-simple.so.0`):** `pa_simple_new`, `pa_simple_write`, `pa_simple_drain`, `pa_simple_free` (`PA_STREAM_PLAYBACK = 1`, `PA_SAMPLE_FLOAT32LE = 5`). Kompatibel dengan daemon PulseAudio maupun `pipewire-pulse` (ketika PipeWire native gagal atau sandboxed).
    2. **ALSA PCM (`libasound.so.2`):** `snd_pcm_open("default", SND_PCM_STREAM_PLAYBACK, 0)`, `snd_pcm_set_params(SND_PCM_FORMAT_FLOAT_LE = 14, SND_PCM_ACCESS_RW_INTERLEAVED = 3, ch, rate, 1, 50_000)`, `snd_pcm_writei`, `snd_pcm_prepare` (recovery XRUN `-EPIPE`), `snd_pcm_close`.
- **Enum & Pengendali (`AudioBackendMode`):**
  - Perluas `AudioBackendMode`: `PipeWire`, `PulseAudio`, `Alsa`, `SilentTimer`.
  - Perluas parsing `WIN64_AUDIO_BACKEND`:
    - `auto` / unset: coba `PipeWire` → `PulseAudio` → `ALSA` → `SilentTimer`.
    - `pipewire` / `pulse` / `alsa`: coba backend itu saja lalu jatuh ke `SilentTimer` bila gagal.
    - `silent`: langsung `SilentTimer`.
  - Pastikan `Drop` menandai `stop: Arc<AtomicBool>`, men-join worker thread bersih, dan melepas handle `pa_simple`/`snd_pcm_t` tanpa leak.
  - Sediakan helper `probe_available_audio_backend() -> AudioBackendMode` (atau uji buka ringan) untuk `doctor`.

### 5.4 Perintah Diagnostik `dolphin-shadow doctor` (`windows-runtime` + `wayland-runner`)
- **Parser Distro Murni (`crates/windows-runtime/src/core/distro_info.rs` — Miri-tested):**
  - `pub enum DistroFamily { Arch, Fedora, FedoraImmutable, SteamOs, Debian, Suse, NixOs, Unknown }`
  - `pub struct DistroInfo { pub pretty_name: SmallVec<[u8; 96]>, pub family: DistroFamily }`
  - `pub fn parse_os_release(content: &str, is_ostree_booted: bool) -> DistroInfo`:
    - Mengurai `PRETTY_NAME`, `ID`, `ID_LIKE` (strip tanda kutip tunggal/ganda, abaikan komentar `#`).
    - Urutan klasifikasi: `ID == "steamos"` → `SteamOs`; `ID == "nixos"` → `NixOs`; `arch` di `ID`/`ID_LIKE` → `Arch`; `fedora`/`rhel` di `ID`/`ID_LIKE` → `FedoraImmutable` (jika `is_ostree_booted`) atau `Fedora`; `debian`/`ubuntu` di `ID`/`ID_LIKE` → `Debian`; `suse`/`opensuse` di `ID`/`ID_LIKE` → `Suse`; selain itu `Unknown`.
  - `pub fn distro_hint(family: DistroFamily, topic: DoctorHintTopic) -> &'static str`: mengembalikan saran perbaikan yang akurat per keluarga distro (dan saran generik Linux untuk `Unknown`) pada topik: `NtSync`, `SyscallUserDispatch`, `Wayland`, `VulkanLoader`, `VulkanVersion13`, `Audio`, `OpenSsl`, `Fonts`, `GamepadPermissions`, `GraphicsBundle`.
- **CLI & Runner (`crates/wayland-runner/src/doctor.rs` + `cli.rs` + `main.rs`):**
  - Tambah varian `CliCommand::Doctor` di `cli.rs` untuk subcommand `doctor` (dan alias `--doctor`, menolak argumen ekstra tak dikenal).
  - Pemeriksaan yang dijalankan (semua non-destruktif, cepat < 500 ms):
    1. `ntsync`: cek `open("/dev/ntsync", O_RDWR)` → `[OK]` / `[FAIL]` (bedakan `ENOENT` vs `EACCES`).
    2. `syscall-ud`: uji `prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0)` (no-op aman: mengembalikan `0` bila didukung kernel) → `[OK]` jika didukung, atau **`[WARN]`** (bukan `[FAIL]`, karena `nt_syscall_trap.rs` sudah memiliki fallback `seccomp-bpf` otomatis dengan overhead lebih tinggi — *keputusan desain implementer*).
    3. `wayland`: coba `WaylandConnection::connect()` → tampilkan `WAYLAND_DISPLAY` & resolusi output `[OK]`, atau `[FAIL]` bila tidak aktif.
    4. `cpu/ram`: tampilkan CPU logis & RAM total/available dari `linux_host::platform::hw_info` → `[OK]` (atau `[WARN]` bila RAM total `< 8 GiB`).
    5. `vulkan`: jalankan `probe_vulkan_gpus()`, tampilkan daftar GPU (indeks, `[dGPU]`/`[iGPU]`/`[CPU]`, nama, versi Vulkan `major.minor.patch`, tanda `[selected]` sesuai `GPU=` env aktif). `[FAIL]` jika loader gagal atau tidak ada GPU Vulkan; `[WARN]` jika GPU terpilih `< Vulkan 1.3` (DXVK `v3.2.1` & vkd3d-proton `v3.2` butuh Vulkan 1.3) atau GPU terpilih bertipe `CPU` (`llvmpipe`).
    6. `audio`: uji konektivitas nyata singkat via `PipeWireSink::open(48_000, 2)` lalu segera di-drop (menghormati env `WIN64_AUDIO_BACKEND` sama persis seperti saat menjalankan game, sehingga tidak positif palsu jika `libpipewire-0.3.so.0` terpasang tanpa daemon aktif — *keputusan desain implementer*); `[OK]` untuk `PipeWire`/`PulseAudio`/`Alsa`, atau `[WARN]` jika jatuh ke `SilentTimer`.
    7. `tls/ca`: cek `dlopen("libssl.so.3"/".4")` + bundle CA sistem (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`) → `[OK]` / `[WARN]`.
    8. `fonts`: cek keberadaan file `.ttf`/`.otf`/`.ttc` di `/usr/share/fonts` atau `/usr/local/share/fonts` → `[OK]` / `[WARN]`.
    9. `graphics-dlls`: cek discovery bundle DXVK + vkd3d-proton (`graphics_sync::resolve_component_source`) → `[OK]` bila 6 DLL ditemukan atau `[WARN]` bila belum di-stage (sarankan `scripts/fetch-graphics-dlls.sh` / ekstrak tarball lengkap).
    10. `gamepad`: cek jumlah `/dev/input/event*` yang readable oleh user saat ini → `[OK]` bila ada, `[WARN]` (bukan FAIL!) bila `0` dengan hint udev/grup `input`.
  - Ringkasan akhir: `Summary: X ok, Y warn, Z fail`; exit code `0` jika `Z == 0`, selain itu `1`.

## 6. Yang Diserahkan ke Implementer
- Urutan task TDD (RED→GREEN), batas ukuran setiap file `.rs` (`<= 600` soft / `<= 1.000` prod / `<= 1.200` total), detail layout struct C `pa_sample_spec` (12 byte) & `VkPhysicalDeviceProperties` (824 byte, compile-time `offset_of!` assert), serta pemeliharaan zero-regression pada DX12 smoke, ZZZ (`PROFILE=zzz`), dan HSR (`PROFILE=hsr`).
