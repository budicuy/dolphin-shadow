# Rencana Implementasi Milestone 2 — Wave 2C (`vulkan-1.dll`, DXVK Bersama, & `dx11_triangle_test.exe`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengimplementasikan modul builtin `vulkan-1.dll` (`extern "win64"` → `extern "C"` adapter trampolines + translasi `VK_KHR_win32_surface` → `VK_KHR_wayland_surface`), memuat `dxgi.dll` + `d3d11.dll` DXVK asli bersama-sama, dan menampilkan frame segitiga DX11 pertama di desktop Wayland menggunakan fixture freestanding `dx11_triangle_test.exe` dengan bytecode DXBC valid (`ISGN`/`OSGN`/`SHDR` + MD5 checksum).

**Architecture:** `vulkan-1.dll` lives exclusively inside `crates/wayland-runner` (`win64-wayland-runner`) and loads `libvulkan.so.1` permanently via `OnceLock` + `dlopen`. Sebuah skrip generator offline `scripts/gen_vulkan_thunks.py` mem-parse `/usr/include/vulkan/vulkan_core.h` untuk menghasilkan ~307 trampoline bertipe tepat (`vulkan_thunks.rs`, maksimal 11 argumen, 5 fungsi float skalar) tanpa `build.rs` dan tanpa crate eksternal baru. Empat crate inti tetap 100% `#![no_std]` tanpa `std`/`libc`/`wayland`/`vulkan`.

**Tech Stack:** Rust 2024, `libvulkan.so.1` (`1.4.370`), `libwayland-client.so.0` (`1.26.0`), `/usr/include/vulkan/vulkan_core.h`, `/usr/include/vulkan/vulkan_wayland.h`, `clang` + `lld-link` + `llvm-dlltool` (freestanding PE32+), Python 3 (generator offline DXBC & thunk Vulkan), DXVK asli (`dxgi.dll` + `d3d11.dll`, read-only dari prefix lokal).

**Spec:** `docs/superpowers/specs/2026-12-29-milestone2-dxvk-wayland-design.md`

---

## Global Constraints

- Header baris 1 pada setiap berkas `.rs`: `// Copyright (c) budicuy by dolphin developer 2026`
- Dilarang memuat kata `dolphin` atau `shadow` pada nama crate, modul, tipe, fungsi, variabel, binary, `Cargo.toml`, komentar, maupun output CLI (kecuali baris header copyright dan assertion tes negatif).
- Dilarang memakai `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, atau `clippy::pedantic`. Pertahankan `dead_code = "deny"`, `warnings = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, dan `clippy.toml` `too-many-arguments-threshold = 12`.
- Disiplin Tipe Data & ABI (`AGENTS.md` §7): struct ABI `#[repr(C)]` fixed-width + `const _: () = assert!(size_of/offset_of!)`, `TryFrom`/`checked_*`, `NonNull`/`NonZero*`, *strict provenance*, dan `// SAFETY:` di atas setiap blok `unsafe`.
- Empat crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap `#![no_std]` tanpa `std`/`libc`/`wayland`/`vulkan`; Wayland-only (nol X11); NTSync-only (nol Fsync/Esync); nol crate baru di `Cargo.lock`; nol perubahan/salinan dari `dolphin-proton`.
- Jangan commit binary DXVK atau game berhak cipta (`dxgi.dll`, `d3d11.dll`, `StarRail.exe`).
- **ABI Vulkan kritis:** DILARANG mengembalikan pointer fungsi `libvulkan.so.1` (SysV AMD64) mentah ke guest Win64 (`extern "win64"`). Seluruh simbol `vk*` wajib melewati trampoline adapter bertipe di `vulkan_thunks.rs` (atau `None` + log bila tidak dikenal).
- **Pengingat user #2:** Bytecode DXBC VS/PS di `dx11_triangle_test.exe` wajib lengkap dan valid (chunk `ISGN`/`OSGN`/`SHDR` + checksum MD5 DXBC sesuai algoritma DXBC Microsoft) agar lolos parser DXBC DXVK.

## Review Focus

1. **Ketepatan ABI `extern "win64"` → `extern "C"` pada fungsi Vulkan:** fungsi float skalar (`vkCmdSetDepthBias`, `vkCmdSetDepthBounds`, `vkCmdSetExtraPrimitiveOverestimationSizeEXT`, `vkCmdSetLineWidth`, `vkSetDeviceMemoryPriorityEXT`) dan fungsi >4 argumen (hingga 11 argumen) tidak boleh korup register/stack saat dipanggil DXVK; fungsi `vk*` tidak dikenal wajib mengembalikan null + log (tidak pernah mengembalikan pointer SysV mentah). → Diuji di **Task 1**.
2. **Lifetime `libvulkan.so.1` dan `instance`/`device` dispatch slots:** `libvulkan.so.1` disimpan permanen dalam `OnceLock` (tanpa use-after-`dlclose`), dan slot instance vs device dipisahkan sehingga `vkGetDeviceProcAddr` tidak merusak slot instance. → Diuji di **Task 1**.
3. **Translasi `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` & `HWND` tidak valid:** `vkEnumerateInstanceExtensionProperties` harus melaporkan `VK_KHR_win32_surface` bila host punya `VK_KHR_wayland_surface`; `vkCreateInstance` menyalin dan mengganti nama ekstensi tanpa memutasi buffer caller; `vkCreateWin32SurfaceKHR` menolak `pCreateInfo`/`pSurface` null atau `HWND` tidak dikenal dengan `VK_ERROR_INITIALIZATION_FAILED` / `VK_ERROR_SURFACE_LOST_KHR` tanpa crash. → Diuji di **Task 1** & **Task 2**.
4. **Validitas DXBC & MD5 checksum:** chunk `ISGN`, `OSGN`, `SHDR` (SM 4.0 `vs_4_0`/`ps_4_0`), offset header `RDEF`/`ISGN`/`OSGN`/`SHDR`, panjang 4-byte aligned, dan 16-byte DXBC MD5 checksum wajib valid sebelum dimuat ke DXVK. → Diuji di **Task 3** (verifikasi parser Python + uji live `CreateVertexShader`/`CreatePixelShader` DXVK di **Task 4**).
5. **Pemuatan bersama `dxgi.dll` + `d3d11.dll` & isolasi dual-runner:** impor statis `d3d11.dll → dxgi.dll!CreateDXGIFactory1` harus terselesaikan dari `--prefix`, `win64-runner` tetap statis ELF64 (~`407K`, nol dynamic section), dan tidak ada binary DXVK masuk git. → Diuji di **Task 2**, **Task 4**.

---

## Peta Berkas

- **Buat Baru:**
  - `scripts/gen_vulkan_thunks.py` — generator offline yang mem-parse `/usr/include/vulkan/vulkan_core.h` dan menghasilkan `crates/wayland-runner/src/vulkan_thunks.rs` (307 fungsi DXVK, max 11 argumen, 5 float skalar).
  - `crates/wayland-runner/src/vulkan_thunks.rs` — tabel slot atomik terpisah (instance & device) + trampoline `extern "win64"` → `extern "C"` yang dihasilkan generator.
  - `crates/wayland-runner/src/vulkan_bridge.rs` — modul builtin `vulkan-1.dll` (`OnceLock<VulkanLibrary>`, `vkEnumerateInstanceExtensionProperties`, `vkCreateInstance`, `vkCreateWin32SurfaceKHR`, `vkGetPhysicalDeviceWin32PresentationSupportKHR`, `vkQueuePresentKHR` + `pump_wayland_events()`, stub `VK_ERROR_EXTENSION_NOT_PRESENT` untuk ekstensi Win32 non-surface).
  - `scripts/gen_dxbc_shaders.py` — generator offline shader SM 4.0 (`vs_4_0` & `ps_4_0`) lengkap dengan chunk `ISGN`/`OSGN`/`SHDR` dan DXBC MD5 checksum valid.
  - `fixtures/windows-m2/dx11_triangle_test.c`, `fixtures/windows-m2/dx11_shaders.h`, `fixtures/windows-m2/user32_m2.def`, `fixtures/windows-m2/kernel32_m2.def`, `fixtures/windows-m2/d3d11_m2.def`, `fixtures/windows-m2/dxgi_m2.def`, `fixtures/windows-m2/build_m2_fixtures.sh`.
  - `docs/superpowers/reports/2026-12-29-milestone2-wave2c-report.md` — laporan verifikasi akhir M2.
- **Modifikasi:**
  - `crates/wayland-runner/src/user32_api.rs` — hapus `let _ = lookup_wayland_window_ptrs(hwnd);`, tambah `pub fn active_wayland_display_ptr() -> Option<*mut u8>`.
  - `crates/wayland-runner/src/main.rs` — daftarkan `BuiltinRegistration` `"vulkan-1.dll"` pada `run` CLI.
  - `crates/linux-host/src/module_loader.rs` (hanya jika pengujian Task 2/4 menemukan gap nyata pada resolusi case-insensitive `dxgi.dll!CreateDXGIFactory1` atau DXVK runtime).

---

### Task 1: Generator `vulkan_thunks.rs` & Modul Builtin `vulkan-1.dll`

**Files:**
- Create: `scripts/gen_vulkan_thunks.py`
- Create: `crates/wayland-runner/src/vulkan_thunks.rs` (hasil generator, di-commit)
- Create: `crates/wayland-runner/src/vulkan_bridge.rs`
- Modify: `crates/wayland-runner/src/user32_api.rs` (tambah `active_wayland_display_ptr`, hapus `let _ = lookup_wayland_window_ptrs(hwnd);`)

**Interfaces:**
- Consumes: `DynamicLibrary` (`ffi.rs`), `lookup_wayland_window_ptrs`, `active_wayland_display_ptr`, `pump_wayland_events` (`user32_api.rs`).
- Produces:
  - `pub const BUILTIN_VULKAN1_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0008);`
  - `pub fn resolve_vulkan1_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>`
  - Struct ABI `VkExtensionProperties` (`260B`), `VkInstanceCreateInfo` (`64B`), `VkWin32SurfaceCreateInfoKHR` (`40B`, `hwnd` di offset `24`), `VkWaylandSurfaceCreateInfoKHR` (`32B`, `s_type = 1000006000`).
  - `vulkan_thunks`: `resolve_instance_thunk(name: &str, raw_fn: usize) -> Option<usize>`, `resolve_device_thunk(name: &str, raw_fn: usize) -> Option<usize>`, dan `thunk_count() -> usize`.

- [ ] **Step 1: Tulis unit test yang gagal di `crates/wayland-runner/src/vulkan_bridge.rs`**

Uji:
- `vulkan_bridge_abi_structs_match_spec`: `size_of` & `offset_of!` untuk `VkExtensionProperties` (260B), `VkInstanceCreateInfo` (64B), `VkWin32SurfaceCreateInfoKHR` (40B), `VkWaylandSurfaceCreateInfoKHR` (32B).
- `vulkan_bridge_exposes_win32_surface_when_host_has_wayland`: panggil `vkEnumerateInstanceExtensionProperties(null, &mut count, props)` lewat `resolve_vulkan1_symbol`, pastikan `VK_KHR_win32_surface` ada bila host (`libvulkan.so.1`) mendukung `VK_KHR_wayland_surface`.
- `vulkan_bridge_rejects_invalid_win32_surface_and_unknown_proc`: pastikan `vkCreateWin32SurfaceKHR(0, null, null, null)` mengembalikan `VK_ERROR_INITIALIZATION_FAILED` (`-3`), `vkCreateWin32SurfaceKHR` dengan `hwnd = 0xDEAD` mengembalikan `VK_ERROR_SURFACE_LOST_KHR` (`-1000000000`), dan `vkGetInstanceProcAddr(0, "vkDoesNotExistFake")` mengembalikan null (tidak pernah pointer SysV mentah).
- `vulkan_thunks_keep_instance_and_device_slots_distinct_and_cover_float_funcs`: verifikasi `thunk_count() >= 300`, termasuk `vkCmdSetDepthBias`, `vkCmdSetDepthBounds`, `vkCmdSetLineWidth`, `vkSetDeviceMemoryPriorityEXT`, `vkQueuePresentKHR`, serta instance slot dan device slot tidak saling menimpa.

- [ ] **Step 2: Jalankan generator `scripts/gen_vulkan_thunks.py` dan implementasikan `vulkan_bridge.rs`**

Run (verifikasi RED sebelum implementasi `vulkan_bridge.rs`): `cargo test -p wayland-runner vulkan_bridge` (pastikan gagal karena belum terimplementasi).

Generator `scripts/gen_vulkan_thunks.py`:
- Membaca `/usr/include/vulkan/vulkan_core.h`, mengekstrak `PFN_vk*` untuk seluruh fungsi Vulkan DXVK (`dxgi.dll` + `d3d11.dll`, atau daftar statis tertanam di skrip agar tidak bergantung pada lokasi DXVK saat re-generate).
- Memastikan seluruh fungsi `<= 11` argumen (`clippy.toml` threshold `12`), menangani 5 fungsi scalar `f32`, `void` vs `u64` return, dan menghasilkan header `// Copyright (c) budicuy by dolphin developer 2026`, doc comment, `// SAFETY:`, tanpa `#[allow]`, tanpa `.unwrap()`, tanpa `dolphin`/`shadow`.
- Untuk `vkCreateInstance`, `vkEnumerateInstanceExtensionProperties`, `vkCreateWin32SurfaceKHR`, `vkGetPhysicalDeviceWin32PresentationSupportKHR`, `vkQueuePresentKHR`, dan `vkGetInstanceProcAddr`/`vkGetDeviceProcAddr`, `vulkan_bridge.rs` meng-override dengan wrapper translasi khusus!
- Simpan `libvulkan.so.1` permanen di `OnceLock<Result<&'static VulkanLibrary, String>>` (`Box::leak`).

- [ ] **Step 3: Jalankan test & Clippy `wayland-runner`**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p wayland-runner && cargo clippy -p wayland-runner --all-targets -- -D warnings`
Expected: PASS, 0 warning.

- [ ] **Step 4: Commit Task 1**

```bash
git add scripts/gen_vulkan_thunks.py crates/wayland-runner/src/vulkan_thunks.rs crates/wayland-runner/src/vulkan_bridge.rs crates/wayland-runner/src/user32_api.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): add generated Vulkan Win64->SysV thunks and builtin vulkan-1.dll bridge"
```

---

### Task 2: Registrasi `vulkan-1.dll` di CLI & Verifikasi Real `VkInstance` + `VkSurfaceKHR` Wayland

**Files:**
- Modify: `crates/wayland-runner/src/main.rs`
- Modify (jika ada gap nyata): `crates/linux-host/src/module_loader.rs`

**Interfaces:**
- Consumes: `BUILTIN_VULKAN1_HANDLE`, `resolve_vulkan1_symbol` (Task 1).
- Produces: `win64-wayland-runner run` mendaftarkan `user32.dll`, `gdi32.dll`, dan `vulkan-1.dll` sebelum memuat executable.

- [ ] **Step 1: Tulis unit test yang gagal untuk pembuatan `VkInstance` + `VkSurfaceKHR` nyata lewat `vulkan-1.dll` Win64 ABI**

Tambahkan di `crates/wayland-runner/src/vulkan_bridge.rs`:
- `vulkan_bridge_creates_real_instance_and_wayland_surface`: jika `WAYLAND_DISPLAY` tersedia, buat `WaylandWindow` lewat `user32_api` (atau helper internal `create_test_wayland_window`), panggil `vkCreateInstance` dengan `"VK_KHR_surface"` + `"VK_KHR_win32_surface"` via trampoline `extern "win64"`, lalu `vkCreateWin32SurfaceKHR` dengan `hwnd` tersebut → verifikasi `VK_SUCCESS (0)` & `surface != 0`, lalu `vkDestroySurfaceKHR` & `vkDestroyInstance`!

- [ ] **Step 2: Daftarkan `vulkan-1.dll` di `main.rs` (`run`) dan verifikasi test lulus**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p wayland-runner -- vulkan_bridge && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS, 0 warning (`VkInstance` & `VkWaylandSurfaceKHR` nyata berhasil dibuat dan dihancurkan di GPU/Mesa host!).

- [ ] **Step 3: Commit Task 2**

```bash
git add crates/wayland-runner/src/main.rs crates/wayland-runner/src/vulkan_bridge.rs
git commit -m "feat(wayland-runner): register builtin vulkan-1.dll and verify live Wayland VkSurfaceKHR"
```

---

### Task 3: Generator DXBC SM 4.0 Valid (`ISGN`/`OSGN`/`SHDR` + MD5) & Fixture Freestanding `dx11_triangle_test.exe`

**Files:**
- Create: `scripts/gen_dxbc_shaders.py`
- Create: `fixtures/windows-m2/dx11_shaders.h` (hasil generator, berisi array C `VS_DXBC` & `PS_DXBC`)
- Create: `fixtures/windows-m2/dx11_triangle_test.c`
- Create: `fixtures/windows-m2/kernel32_m2.def`, `user32_m2.def`, `d3d11_m2.def`, `dxgi_m2.def`
- Create: `fixtures/windows-m2/build_m2_fixtures.sh`

**Interfaces:**
- Consumes: `kernel32.dll`, `user32.dll`, `d3d11.dll`, `dxgi.dll` (via import lib dari `llvm-dlltool`).
- Produces: `fixtures/windows-m2/build/dx11_triangle_test.exe` (PE32+ freestanding tanpa Wine/`mingw-w64`/`dxc`).

**Detail Wajib DXBC (`scripts/gen_dxbc_shaders.py`):**
- **Container DXBC:** `b"DXBC"` + `16B MD5 checksum` + `u32 version = 1` + `u32 total_size` + `u32 chunk_count = 3` + `3 * u32 chunk_offsets` + chunks **`ISGN`**, **`OSGN`**, **`SHDR`**.
- **Algoritma MD5 DXBC Microsoft (wajib tepat!):** hash dimulai dari byte offset `20` (`version` hingga akhir container) dengan bit-padding khusus Microsoft DXBC (bukan padding MD5 standar murni bila `(len % 64) >= 56`; lebih tepat: hitung blok penuh 64B dengan `number_of_bits = len * 8`, dan untuk blok terakhir `< 56` byte letakkan `0x80` + padding nol + `(len << 3)` di byte `56..60` dan `(len >> 2) | 1` di byte `60..64` — **diverifikasi live terhadap parser DXBC milik DXVK di Task 4!**).
- **VS (`vs_4_0`):** memakai `SV_VertexID` (input `ISGN` 1 entri: `SV_VertexID`, `system_value=6`, `component_type=1` uint32, `mask=0x1`, `rw_mask=0x1`). Menghasilkan 3 posisi clip-space segitiga (`(-0.6,-0.5,0,1)`, `(0.6,-0.5,0,1)`, `(0.0,0.6,0,1)`) dan warna RGB per vertex (`o0 = SV_Position`, `o1 = COLOR`).
- **PS (`ps_4_0`):** input `SV_Position` + `COLOR` (`v1`), output `SV_Target` (`o0 = v1`).

- [ ] **Step 1: Tulis `scripts/gen_dxbc_shaders.py` beserta self-test header/offset/checksum & jalankan**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && python3 scripts/gen_dxbc_shaders.py --output fixtures/windows-m2/dx11_shaders.h --verify`
Expected: `DXBC verified: vs=<N>B ps=<M>B` (magic `DXBC`, 3 chunk `ISGN`/`OSGN`/`SHDR`, checksum 16B cocok).

- [ ] **Step 2: Tulis `dx11_triangle_test.c`, berkas `.def`, dan `build_m2_fixtures.sh` lalu build**

`dx11_triangle_test.c`:
- Memverifikasi vtable COM slot DX11/DXGI sesuai ABI `d3d11.h` / `dxgi.h` Microsoft x64:
  - `IDXGISwapChain`: `[8] Present`, `[9] GetBuffer`.
  - `ID3D11Device`: `[9] CreateRenderTargetView`, `[12] CreateVertexShader`, `[15] CreatePixelShader`, `[40] GetImmediateContext`? (Cek persis urutan `d3d11.h` lewat skrip/header sebelum kompilasi!).
  - `ID3D11DeviceContext`: `[11] PSSetShader`, `[13] Draw`, `[23] VSSetShader`, `[24] IASetPrimitiveTopology`, `[33] OMSetRenderTargets`, `[44] RSSetViewports`, `[50] ClearRenderTargetView`.
- Memuat `dxgi.dll` dan `d3d11.dll`, membuat `HWND` Wayland `640x480`, memanggil `D3D11CreateDeviceAndSwapChain`, membuat RTV + VS + PS, merender 30 frame segitiga RGB dengan `ClearRenderTargetView` biru gelap + `Draw(3, 0)` + `Present(1, 0)`, melepas objek COM, `DestroyWindow`, mencetak `PASS: DX11 triangle rendered 30 frames\n`, `ExitProcess(0)`.

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && bash fixtures/windows-m2/build_m2_fixtures.sh`
Expected: `fixtures/windows-m2/build/dx11_triangle_test.exe` terbangun bersih tanpa error/warning.

- [ ] **Step 3: Commit Task 3**

```bash
git add scripts/gen_dxbc_shaders.py fixtures/windows-m2/dx11_shaders.h fixtures/windows-m2/dx11_triangle_test.c fixtures/windows-m2/*.def fixtures/windows-m2/build_m2_fixtures.sh
git commit -m "feat(fixtures): add SM4.0 DXBC generator (ISGN/OSGN/SHDR+MD5) and freestanding dx11_triangle_test.exe"
```

---

### Task 4: Uji Live DXVK + `dx11_triangle_test.exe` di Wayland, Perbaiki Gap Runtime Nyata, & Verifikasi Akhir M2

**Files:**
- Modify (hanya jika uji live DXVK memunculkan gap nyata): berkas terkait di `linux-host` / `wayland-runner` / `windows-runtime`.
- Create: `docs/superpowers/reports/2026-12-29-milestone2-wave2c-report.md`

- [ ] **Step 1: Jalankan `win64-wayland-runner run` pada `dx11_triangle_test.exe` dengan DXVK asli**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
DXVK_LOG_LEVEL=info ./target/release/win64-wayland-runner run \
  --prefix=/home/budicuy/Faugus/stella-sora/drive_c/windows/system32 \
  --trace-module=dxgi,d3d11,vulkan-1 \
  fixtures/windows-m2/build/dx11_triangle_test.exe
```
Expected: Melihat `dxgi.dll` & `d3d11.dll` dimuat bersama, `CreateDXGIFactory1` terselesaikan, `vkCreateInstance` + `vkCreateWin32SurfaceKHR` (→ `vkCreateWaylandSurfaceKHR`) sukses, DXBC VS/PS diterima DXVK, **30 frame `Present` sukses**, output **`PASS: DX11 triangle rendered 30 frames`**, exit `0`!

- [ ] **Step 2: Diagnosa & perbaiki gap runtime nyata (dengan TDD)**

Jika ada crash, exception C++ DXVK, simbol runtime tak terduga (mis. `__C_specific_handler` / `LoadLibrary` / `vk*` / `crt`), diagnosa via crash backtrace `<modul>+0xRVA` dan `--trace-module`, tulis unit test yang gagal dulu, perbaiki minimal, lalu ulangi Step 1 hingga `dx11_triangle_test.exe` lulus penuh dengan exit `0`.

- [ ] **Step 3: Jalankan seluruh suite verifikasi akhir Milestone 2**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo build --release -p executable-runner -p wayland-runner && \
readelf -d target/release/win64-runner
```
Serta audit `AGENTS.md` (nol `#[allow]`, nol `.unwrap()`/`.expect()`, nol `dolphin`/`shadow` di luar header baris 1 & tes negatif, nol header hilang, nol `libc`/`wayland`/`vulkan`/`std` pada 4 crate inti, nol file DXVK di `git status`).

- [ ] **Step 4: Tulis laporan akhir M2 Wave 2C dan commit**

```bash
git add docs/superpowers/reports/2026-12-29-milestone2-wave2c-report.md
git commit -m "docs(m2-wave2c): record first DXVK DX11 triangle on Wayland verification report"
```
