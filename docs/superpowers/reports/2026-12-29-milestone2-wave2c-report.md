# Laporan Verifikasi Milestone 2 — Wave 2C (Frame Segitiga DX11 Pertama di Wayland)

> **Tanggal:** 2026-12-29
> **Branch:** `main`
> **Commit rentang:** `7f4fe77..HEAD`
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

## Ringkasan Deliverable

1. **`scripts/gen_vulkan_thunks.py` + `crates/wayland-runner/src/vulkan_thunks.rs` (`734465b`):**
   - Generator offline berbasis `/usr/include/vulkan/vulkan_core.h` menghasilkan **307 trampoline ABI `extern "win64"` → `extern "C"`** (65 signature unik, maks 11 argumen, termasuk 5 fungsi float skalar) dengan slot dispatch instance dan device terpisah (nol `build.rs`, nol crate eksternal baru).
2. **`crates/wayland-runner/src/vulkan_bridge.rs` (`734465b`):**
   - Builtin `vulkan-1.dll` (`BUILTIN_VULKAN1_HANDLE = 0xFFFF_0000_0000_0008`), `libvulkan.so.1` residen permanen via `OnceLock`, `VULKAN_LOADER_LOCK` untuk mencegah race inisialisasi loader Vulkan lintas thread.
   - Translasi `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` (`s_type = 1_000_006_000`, `VkWin32SurfaceCreateInfoKHR` 40B `hwnd@32`, `VkWaylandSurfaceCreateInfoKHR` 40B `display@24`, `surface@32`), `vkQueuePresentKHR` + `pump_wayland_events()`, dan penolakan aman untuk `vk*` tak dikenal / ekstensi Win32 non-surface.
   - Fix bug `XdgShellInterfaces::init(null)` yang mencemari cache `OnceLock` saat unit test paralel (dipisah ke `build()`).
3. **`scripts/gen_dxbc_shaders.py` + `fixtures/windows-m2/` (`3f2272e` + fix checksum & `o*` readback):**
   - Generator shader SM 4.0 (`vs_4_0` 524B berbasis `SV_VertexID` segitiga RGB & `ps_4_0` 260B) lengkap dengan chunk `ISGN`/`OSGN`/`SHDR` dan **checksum MD5 DXBC Microsoft valid** (`w_bits = (len << 3)`, `w_hi = (len << 1) | 1`).
   - Fix opcode VS `DCL_INPUT_SGV` (`0x64` → `0x61`) dan penggunaan register temp `r1`/`r2` (tidak membaca balik `o0`/`o1`).
   - Fixture freestanding `dx11_triangle_test.exe` (`7.0K`, `clang` + `lld-link` + `llvm-dlltool`).
4. **`crates/linux-host/src/dxvk_support_api.rs` + `image_loader.rs`:**
   - Menambahkan builtin minimal `ntdll.dll!RtlDllShutdownInProgress` (`BUILTIN_NTDLL_HANDLE = 0xFFFF_0000_0000_0009`) karena DXVK v3.2.1 memanggil hasil `GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDllShutdownInProgress")` tanpa null-check saat teardown swapchain.

## Bukti Eksekusi Live DXVK v3.2.1 di Wayland

Command (prefix bersih hanya berisi salinan read-only `dxgi.dll` + `d3d11.dll` DXVK):
```text
win64-wayland-runner run --prefix=/tmp/clean_dxvk_prefix fixtures/windows-m2/build/dx11_triangle_test.exe
```
Hasil:
```text
OK: CreateDXGIFactory1
OK: D3D11CreateDeviceAndSwapChain
OK: DXBC VS/PS accepted by DXVK
OK: 30 frames presented
OK: release ps
OK: release vs
OK: release rtv
OK: release swapchain
OK: release ctx
OK: release device
PASS: DX11 triangle rendered 30 frames
EXIT=0
```
Ringkasan log DXVK (`app_dxgi.log` / `app_d3d11.log`):
- `Vulkan: Found vkGetInstanceProcAddr in vulkan-1.dll`
- `Enabled instance extensions: VK_EXT_swapchain_colorspace, VK_KHR_get_surface_capabilities2, VK_KHR_surface, VK_KHR_surface_maintenance1, VK_KHR_win32_surface`
- `Found device: NVIDIA GeForce GTX 1660 SUPER (NVIDIA 620.85.2)`
- `Maximum supported feature level: D3D_FEATURE_LEVEL_12_1` (`Using feature level D3D_FEATURE_LEVEL_11_0`)
- `30/30` panggilan `vulkan-1.dll!vkQueuePresentKHR -> 0x0` (`VK_SUCCESS`).

## Hasil Verifikasi Akhir Milestone 2

- **`cargo test --workspace`:** **165/165 PASS** (`executable-runner` E2E 19, `linux-host` 61, `portable-executable` 21, `wayland-runner` 17, `windows-runtime` 47).
- **`cargo clippy --workspace --all-targets -- -D warnings`:** **0 warning**.
- **Perbaikan Final Review Pass (4 Important):**
  - `scripts/gen_vulkan_thunks.py` kini mem-parse `typedef enum`, `VK_DEFINE_*HANDLE`, dan rantai `typedef` transitif langsung dari `vulkan_core.h` (memperbaiki 11 parameter enum 32-bit yang sebelumnya terklasifikasi `u64`, tanpa heuristik sufiks; **307 entries, 63 unique signatures**).
  - Urutan vertex segitiga di `scripts/gen_dxbc_shaders.py` diperbaiki ke **clockwise** (`(-0.6,-0.5) → (0.0,0.6) → (0.6,-0.5)`) agar lolos default D3D11 back-face culling (`CULL_BACK`, `FrontCounterClockwise = FALSE`).
  - `win64_exit_process` kini memanggil `set_process_shutdown_in_progress(true)` sebelum `DLL_PROCESS_DETACH`.
  - `vulkan_bridge.rs` mereset `RAW_CREATE_WAYLAND_SURFACE`/`RAW_WAYLAND_PRESENT_SUPPORT` secara tidak bersyarat pada `vkCreateInstance` dan memisahkan slot/wrapper `RAW_INST_QUEUE_PRESENT` vs `RAW_DEV_QUEUE_PRESENT`.
- **Release Binaries:**
  - `win64-runner`: **`409K`**, ELF64 statis murni (`readelf -d`: nol daerah dinamis).
  - `win64-wayland-runner`: **`1.3M`**, ELF64 dinamis glibc + `libwayland-client.so.0` + `libvulkan.so.1`.
- **Audit `AGENTS.md`:** 0 `#[allow]`, 0 `.unwrap()`/`.expect()`, 0 `dolphin`/`shadow` di luar header baris 1 & tes negatif, 0 header hilang, 0 dependensi `libc`/`wayland`/`vulkan`/`std` pada 4 crate inti, 0 binary DXVK/game di repository.

## Langkah Berikutnya (Milestone 3 — `StarRail.exe`)

Milestone 2 selesai penuh. Tahap berikutnya adalah brainstorming & rencana **Milestone 3**:
- **Wave 3A:** audit `GameAssembly.dll` + `mhypbase.dll`, prefix tipis (`drive_c/`, drive DOS non-`Z:`, sync `Fonts/`, shader cache DXVK), `CreateProcessW` + emulasi parent `steam.exe` (opt-in generik tanpa IPC).
- **Wave 3B:** `ws2_32.dll` + HTTPS/TLS (CA sistem Linux), `crypt32.dll`/`wintrust.dll` + flag opt-in generik `BLOCK_FIRST_REQ=1` & `STUB_WINTRUST=1`.
- **Wave 3C:** XInput (`evdev`/`hidraw`), audio **PipeWire**, Wayland relative mouse / pointer lock, dan uji boot + login `StarRail.exe`.
