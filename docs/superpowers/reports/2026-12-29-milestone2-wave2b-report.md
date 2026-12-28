# Laporan Verifikasi Milestone 2 — Wave 2B

> **Tanggal:** 2026-12-29
> **Branch:** `main`
> **Commit rentang:** `066a808..7b417c5`
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

## Ringkasan Deliverable

1. **`windows-runtime` (`b274562`):**
   - Menambahkan 46 simbol DXVK (`user32.dll` 25 + `gdi32.dll` 21) → `WAVE_TWO_B_SYMBOLS` (**241 simbol**).
   - Menambahkan `window_types.rs` Miri-pure (`WindowHandle`, `RectLayout` 16B `#[repr(C)]`, `WindowClassRecord`, `WindowRecord`, `WindowRegistry`) dengan aritmetika saturasi `i32` dan validasi `HWND` invalid/mati.
2. **`linux-host` (`7218a8f`):**
   - Menambahkan RAII `CrashAltStackGuard` (`install_current_thread_sigaltstack`) per thread sekunder.
   - Menambahkan trait pluggable `ThreadSpawner`, `RawCloneSpawner` (default raw `clone()`), `ThreadLaunchRequest`, `ThreadJoinFn` idempoten pada `ThreadControlBlock`, `prepare_child_bootstrap`, `run_child_bootstrap_and_return`, dan `finalize_thread_exit_without_os_exit`.
   - Menambahkan `BuiltinRegistration`, `RunnerOptions`, `inspect_executable_with_registry`, dan `load_and_run_executable_with_options`.
3. **`crates/wayland-runner` (`49e7d58`, `7b417c5`):**
   - Crate binary baru `win64-wayland-runner` tanpa dependensi crate eksternal baru di `Cargo.lock`.
   - `ffi.rs`: binding glibc tipis (`dlopen`/`dlsym`/`dlclose`/`pthread_create`/`pthread_join`/`pthread_exit`).
   - `wayland_protocol.rs`: layout ABI `WlMessage` (24B), `WlInterface` (40B), `WlArgument` (8B) dan tabel `xdg-shell` v7 terverifikasi langsung dari `/usr/share/wayland/wayland.xml` serta `/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml`.
   - `wayland_client.rs`: `WaylandConnection`/`WaylandWindowHandle` memakai `libwayland-client.so.0` asli (`wl_proxy_marshal_array_flags`, tanpa varargs C) dengan pointer `wl_display*`/`wl_surface*` asli.
   - `posix_spawner.rs`: `PosixThreadSpawner` berbasis `pthread_create`/`pthread_join` (aman terhadap `FS`/TCB glibc dan `GS` TEB).
   - `user32_api.rs` (`25` simbol DXVK) + `gdi32_api.rs` (`21` simbol DXVK termasuk 19 `D3DKMT*`) + CLI `inspect`/`run`/`--wayland-check`.

## Hasil Verifikasi

- **`cargo test --workspace`:** **153/153 PASS** (`executable-runner` E2E 19, `linux-host` 60, `portable-executable` 21, `wayland-runner` 7, `windows-runtime` 46).
- **`cargo +nightly miri test -p portable-executable -p windows-runtime`:** **67/67 PASS** (0 UB, 0 leak, 0 provenance violation).
- **`cargo clippy --workspace --all-targets -- -D warnings`:** **0 warning**.
- **Binary Release:**
  - `win64-runner`: **`407K`**, ELF64 statis murni (`readelf -d`: nol daerah dinamis).
  - `win64-wayland-runner`: **`995K`**, ELF64 dinamis glibc (`WAYLAND_DISPLAY` nyata: `output=1920x1080 configured=true closed=false`; `WAYLAND_DISPLAY=nonexistent-test-999`: exit `2` bersih).
- **Audit DXVK Asli (`win64-wayland-runner inspect`):**
  - `dxgi.dll`: **`199 ready, 0 missing`** (`exports=5, tls=present, pdata=7653`).
  - `d3d11.dll`: **`199 ready, 1 missing`** (`dxgi.dll!CreateDXGIFactory1`; `exports=4, tls=present, pdata=10971`).
- **Audit Statis `AGENTS.md`:**
  - `#[allow(...)]`: **0**
  - `.unwrap()` / `.expect()`: **0**
  - `dolphin`/`shadow` di luar header copyright & tes negatif: **0**
  - Header copyright baris 1 hilang: **0**
  - Dependensi `libc`/`wayland`/`vulkan`/`std` pada 4 crate inti: **0**

## Langkah Berikutnya (Wave 2C)

- Daftarkan modul builtin `vulkan-1.dll` (`extern "win64"` → `extern "C"` adapter trampolines + translasi `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` via `lookup_wayland_window_ptrs`).
- Muat bersama `dxgi.dll` + `d3d11.dll` agar `d3d11.dll!CreateDXGIFactory1` terselesaikan.
- Bangun fixture freestanding `dx11_triangle_test.exe` (`ISGN`/`OSGN`/`SHDR` + MD5 checksum DXBC valid) untuk menampilkan frame segitiga DX11 pertama di Wayland.
