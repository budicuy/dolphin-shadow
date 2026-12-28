# Rencana Implementasi Milestone 2 — Wave 2B (`ThreadSpawner`, `win64-wayland-runner`, `USER32.dll`, `GDI32.dll`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menambahkan trait `ThreadSpawner` pluggable di `linux-host`, crate binary grafis terpisah `crates/wayland-runner` (`win64-wayland-runner`) berbasis `dlopen("libwayland-client.so.0")` dengan tabel `wl_interface` terverifikasi XML, serta modul builtin `USER32.dll` (25 simbol DXVK) dan `GDI32.dll` (21 simbol DXVK) sehingga `dxgi.dll` mencapai **`199 ready, 0 missing`** dan `d3d11.dll` mencapai **`199 ready, 1 missing` (`dxgi.dll!CreateDXGIFactory1`)**.

**Architecture:** Empat crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]`, bebas `std`/`libc`/`libwayland`/`libvulkan`, dan `win64-runner` tetap statis ELF64 murni memakai raw `clone()`. Crate baru `crates/wayland-runner` memakai `std` + binding glibc tipis (`dlopen`/`dlsym`/`pthread_create`/`pthread_join`/`pthread_exit`, nol crate eksternal baru di `Cargo.lock`) untuk menyediakan `PosixThreadSpawner` (aman terhadap `FS`/TCB glibc), pointer asli `wl_display*`/`wl_surface*`, serta modul builtin `user32.dll` dan `gdi32.dll` lewat `BuiltinModuleRegistry`.

**Tech Stack:** Rust 2024 (`#![no_std]` inti + `std` di `wayland-runner`), Linux x86-64, `/dev/ntsync`, `glibc 2.44`, `libwayland-client.so.0` (`1.26.0`), `wayland-protocols` (`1.50`, `xdg-shell` v7), Miri (nightly), Clippy `-D warnings`.

**Spec:** `docs/superpowers/specs/2026-12-29-milestone2-dxvk-wayland-design.md`

---

## Global Constraints

- Header baris 1 pada setiap berkas `.rs`: `// Copyright (c) budicuy by dolphin developer 2026`
- Dilarang memuat kata `dolphin` atau `shadow` pada nama crate, modul, tipe, fungsi, variabel, binary, `Cargo.toml`, komentar, maupun output CLI (kecuali baris header copyright dan assertion tes negatif).
- Dilarang memakai `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, atau `clippy::pedantic`. Pertahankan `dead_code = "deny"`, `warnings = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, dan `clippy.toml` `too-many-arguments-threshold = 12`.
- Disiplin Tipe Data & ABI (`AGENTS.md` §7): newtype `#[repr(transparent)]`, struct ABI/biner `#[repr(C)]` fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`) + `const _: () = assert!(size_of/offset_of!)`, parameter `extern "win64"` fixed-width, `enum` pengganti parameter `bool` berderet, `TryFrom`/`from_le_bytes`/`checked_*`, `NonNull`/`NonZero*`, *strict provenance*, dan `SmallVec` inline-first.
- Komentar gaya kernel Linux pada API publik dan `// SAFETY:` tepat di atas setiap blok `unsafe`.
- Empat crate inti tetap `#![no_std]` tanpa `std`, `libc`, `libwayland-client`, atau `libvulkan`; Wayland-only (nol X11); NTSync-only (nol Fsync/Esync); nol perubahan atau salinan kode dari `dolphin-proton`.
- Tidak boleh ada crate baru dari jaringan (`Cargo.lock` tetap offline-clean tanpa `wayland-client`, `wayland-protocols`, `build.rs`, atau `libc`).
- Jangan commit binary game/Windows berhak cipta (`dxgi.dll`, `d3d11.dll`, `StarRail.exe`).
- Seluruh 46 simbol baru Wave 2B (`USER32` 25 + `GDI32` 21) diverifikasi persis terhadap output `win64-runner inspect` pada DXVK asli.
- **Pengingat user #1:** Seluruh `wl_interface` statis (`xdg_wm_base`, `xdg_surface`, `xdg_toplevel`, `xdg_positioner`, `xdg_popup`) dan pemanggilan `wl_proxy_marshal_array_flags` wajib dicocokkan langsung dengan `/usr/share/wayland/wayland.xml` dan `/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml` yang terpasang di mesin.

## Review Focus

1. **Lifetime thread sekunder di bawah `PosixThreadSpawner`:** `CloseHandle` dini atau `reap_all()` saat thread `pthread_create` masih tidur wajib menunggu `pthread_join` (bukan `CLONE_CHILD_CLEARTID`), sehingga `ThreadControlBlock` dan `ThreadContext` tidak pernah dilepas terlalu cepat. → Diuji di **Task 2** dan **Task 3**.
2. **Kesesuaian ABI & versi protokol Wayland XML:** `xdg_wm_base` yang di-bind melebihi versi advertised compositor atau signature/opcode `wl_proxy_marshal_array_flags` yang salah menyebabkan disconnect protokol; wajib di-clamp ke `min(advertised, 7)` dan diverifikasi pada compositor `WAYLAND_DISPLAY` nyata (`roundtrip`, `configure`, `ack_configure`, destroy bersih). → Diuji di **Task 3**.
3. **`HWND` invalid/kosong/sudah dihancurkan & class belum terdaftar di `USER32.dll`:** memanggil `DestroyWindow`, `GetClientRect`, `GetWindowRect`, `GetWindowLongW`, `SetWindowLongW`, `MoveWindow`, `SetWindowPos`, atau `IsWindow` dengan `HWND = 0`, invalid, atau bekas `DestroyWindow` harus aman mengembalikan `0`/`FALSE`; `CreateWindowExW` dengan class tidak terdaftar harus gagal bersih dengan `0`. → Diuji di **Task 1** dan **Task 4**.
4. **Pointer `LPRECT` null & aritmetika `i32` ekstrem pada fungsi `RECT`:** `SetRect`, `OffsetRect`, `AdjustWindowRectEx`, `GetClientRect`, dan `GetWindowRect` wajib menolak pointer null dan memakai `saturating_add`/`saturating_sub` tanpa panic/UB pada koordinat negatif atau batas `i32::MAX`/`i32::MIN`. → Diuji di **Task 1** dan **Task 4**.
5. **Isolasi dual-runner & fallback error Wayland:** `win64-runner` wajib tetap statis ELF64 (`readelf -d` nol dynamic section, nol `libc`/`wayland`/`vulkan`), sementara `win64-wayland-runner` menangani `WAYLAND_DISPLAY` tidak valid secara bersih (error, bukan panic/segfault) dan melaporkan `dxgi.dll: 199 ready, 0 missing` serta `d3d11.dll: 199 ready, 1 missing`. → Diuji di **Task 4** dan **Task 5**.

---

## Peta Berkas

- **Modifikasi:**
  - `Cargo.toml` — tambahkan `"crates/wayland-runner"` ke `members`.
  - `crates/windows-runtime/src/lib.rs` — ekspor `pub mod window_types;`.
  - `crates/windows-runtime/src/symbol_registry.rs` — tambah 46 `SymbolId` (`USER32` 25 + `GDI32` 21), `WAVE_TWO_B_SYMBOLS: [SymbolEntry; 241]`, `SymbolRegistry::wave_two_b()`.
  - `crates/linux-host/src/lib.rs` — ekspor trait `ThreadSpawner`, `RawCloneSpawner`, `SpawnedThreadHandle`, `RunnerOptions`, `BuiltinRegistration`, `inspect_executable_with_registry`, `load_and_run_executable_with_options`.
  - `crates/linux-host/src/crash_handler.rs` — tambah RAII `CrashAltStackGuard` (`install_current_thread_sigaltstack`) untuk memasang `sigaltstack` 64 KiB per thread dan melepasnya saat thread selesai.
  - `crates/linux-host/src/thread_manager.rs` — refactor `spawn_guest_thread` ke `ThreadSpawner` trait + `RawCloneSpawner` default + `SpawnedThreadHandle` (`join_fn` opsional di `ThreadControlBlock` agar `pthread_join` dipakai untuk thread POSIX sementara raw `clone()` tetap memakai `CLONE_CHILD_CLEARTID`).
  - `crates/linux-host/src/win64_api.rs` — simpan `thread_spawner: Option<ThreadSpawnerRef>` di `RuntimeState` & delegasikan `win64_create_thread` + `guest_thread_exit_hook` ke spawner aktif; tambah `pub fn trace_named_call_public`? (sudah `pub fn trace_named_call` atau expose `pub fn trace_named_call` bila masih `pub(crate)`).
  - `crates/linux-host/src/image_loader.rs` — tambah `inspect_executable_with_registry` dan `load_and_run_executable_with_options` (menerima custom `TraceFilter`, `ThreadSpawner`, dan slice builtin tambahan).
- **Buat Baru:**
  - `crates/windows-runtime/src/window_types.rs` — helper Miri-pure `RectLayout` (16B `#[repr(C)]`), `WindowHandle` (`#[repr(transparent)]`), `WindowClassRecord`, `WindowRecord`, `WindowRegistry`.
  - `crates/wayland-runner/Cargo.toml` — manifest crate binary `win64-wayland-runner` (dependensi hanya workspace crates + `smallvec`, nol crate eksternal baru).
  - `crates/wayland-runner/src/ffi.rs` — deklarasi `extern "C"` glibc (`dlopen`, `dlsym`, `dlclose`, `dlerror`, `pthread_create`, `pthread_join`, `pthread_exit`) dengan `// SAFETY:`.
  - `crates/wayland-runner/src/wayland_protocol.rs` — struct ABI `WlMessage` (24B), `WlInterface` (40B), `WlArgument` (8B), listener ABI structs, dan inisialisasi `OnceLock` tabel `xdg_wm_base`/`xdg_surface`/`xdg_toplevel`/`xdg_positioner`/`xdg_popup` persis XML v7.
  - `crates/wayland-runner/src/wayland_client.rs` — `WaylandLibrary`, `WaylandConnection`, `WaylandWindow` (pointer `wl_display*`/`wl_surface*` asli, `xdg_toplevel`, `wl_seat`, `wl_output`, `ping`/`pong`, `configure`/`ack_configure`, `roundtrip`).
  - `crates/wayland-runner/src/posix_spawner.rs` — `PosixThreadSpawner` berbasis `pthread_create` + `GS` TEB + `CrashAltStackGuard` + `pthread_join`/`pthread_exit`.
  - `crates/wayland-runner/src/user32_api.rs` — modul builtin `user32.dll` (25 simbol DXVK) terhubung ke `WindowRegistry` dan `WaylandConnection`.
  - `crates/wayland-runner/src/gdi32_api.rs` — modul builtin `gdi32.dll` (21 simbol DXVK termasuk 19 `D3DKMT*`).
  - `crates/wayland-runner/src/main.rs` — CLI `win64-wayland-runner` (`inspect` dan `run [--prefix=<dir>] [--trace-symbols|--trace-module=<csv>] <exe>`).

---

### Task 1: `windows-runtime` — 46 Simbol Wave 2B (`USER32` + `GDI32`) & `window_types.rs`

**Files:**
- Modify: `crates/windows-runtime/src/lib.rs`
- Modify: `crates/windows-runtime/src/symbol_registry.rs`
- Create: `crates/windows-runtime/src/window_types.rs`

**Interfaces:**
- Consumes: `SymbolId`, `SymbolEntry`, `SymbolRegistry` di `crates/windows-runtime/src/symbol_registry.rs`.
- Produces:
  - `WAVE_TWO_B_SYMBOLS: [SymbolEntry; 241]` dan `pub const fn SymbolRegistry::wave_two_b() -> Self`.
  - `pub struct WindowHandle(pub u64)` (`#[repr(transparent)]`).
  - `pub struct RectLayout { pub left: i32, pub top: i32, pub right: i32, pub bottom: i32 }` (`#[repr(C)]`, 16B) dengan metode `set_rect`, `offset_rect`, `adjust_for_style`.
  - `pub struct WindowClassRecord` dan `pub struct WindowRecord` (menyimpan `hwnd`, `class_name`, `title`, `style`, `ex_style`, `window_rect`, `client_rect`, `window_proc`, `user_data`, `instance`, `native_handle: u64`, `alive: bool`).
  - `pub struct WindowRegistry` dengan `register_class`, `find_class`, `create_window`, `destroy_window`, `get`, `get_mut`, `is_window`, `foreground_window`, `set_window_rect`, `get_window_long`, `set_window_long`.

- [ ] **Step 1: Tulis unit test yang gagal untuk `WAVE_TWO_B_SYMBOLS` dan `window_types`**

Tambahkan di `crates/windows-runtime/src/symbol_registry.rs` (unit tests):
- `symbol_registry_resolves_all_two_hundred_forty_one_wave_two_b_symbols`: pastikan `SymbolRegistry::wave_two_b().entries().len() == 241`, semua resolve ke `entry.id`, `user32.dll!CreateWindowExW` → `Some(SymbolId::CreateWindowExW)`, `gdi32.dll!D3DKMTOpenAdapterFromLuid` → `Some(SymbolId::D3DKMTOpenAdapterFromLuid)`, dan namespace tetap terpisah (`kernel32.dll!CreateWindowExW` → `None`).

Tambahkan di `crates/windows-runtime/src/window_types.rs` (`#[cfg(test)]`):
- `rect_layout_set_offset_and_adjust_saturate_without_overflow`: uji koordinat negatif, `offset_rect` pada `i32::MAX`/`i32::MIN`, dan `adjust_for_style` untuk `WS_CAPTION | WS_THICKFRAME` vs `WS_POPUP`.
- `window_registry_rejects_unregistered_class_invalid_and_destroyed_hwnd`: uji `create_window` dengan class belum terdaftar → `None`, `is_window(WindowHandle(0))` → `false`, `destroy_window(WindowHandle(0xDEAD))` → `None`, buat window valid → `is_window` `true` → `destroy_window` mengembalikan `native_handle` → `is_window` `false`, `get_window_long`/`set_window_long` (`GWL_STYLE = -16`, `GWL_EXSTYLE = -20`, `GWLP_WNDPROC = -4`, `GWLP_USERDATA = -21`, `GWLP_HINSTANCE = -6`).

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p windows-runtime`
Expected: FAIL (`WAVE_TWO_B_SYMBOLS` / `window_types` belum ada).

- [ ] **Step 3: Implementasikan 46 `SymbolId` + `WAVE_TWO_B_SYMBOLS` dan `window_types.rs`**

Daftar persis 46 simbol baru (diverifikasi dari `win64-runner inspect` DXVK asli):
- `user32.dll` (25): `AdjustWindowRectEx`, `ChangeDisplaySettingsExW`, `CreateWindowExW`, `DefWindowProcW`, `DestroyWindow`, `DisplayConfigGetDeviceInfo`, `EnumDisplayMonitors`, `EnumDisplaySettingsW`, `GetClientRect`, `GetDisplayConfigBufferSizes`, `GetForegroundWindow`, `GetMenu`, `GetMonitorInfoW`, `GetWindowLongPtrA`, `GetWindowLongW`, `GetWindowRect`, `IsWindow`, `MonitorFromPoint`, `MoveWindow`, `OffsetRect`, `QueryDisplayConfig`, `RegisterClassExW`, `SetRect`, `SetWindowLongW`, `SetWindowPos`.
- `gdi32.dll` (21): `CreateCompatibleDC`, `D3DKMTCloseAdapter`, `D3DKMTCreateDCFromMemory`, `D3DKMTCreateDevice`, `D3DKMTCreateKeyedMutex2`, `D3DKMTDestroyAllocation`, `D3DKMTDestroyDCFromMemory`, `D3DKMTDestroyDevice`, `D3DKMTDestroyKeyedMutex`, `D3DKMTDestroySynchronizationObject`, `D3DKMTEscape`, `D3DKMTOpenAdapterFromLuid`, `D3DKMTOpenKeyedMutex`, `D3DKMTOpenResource2`, `D3DKMTOpenResourceFromNtHandle`, `D3DKMTOpenSyncObjectFromNtHandle`, `D3DKMTOpenSynchronizationObject`, `D3DKMTQueryResourceInfo`, `D3DKMTQueryResourceInfoFromNtHandle`, `D3DKMTShareObjects`, `DeleteDC`.

Gunakan `#[repr(C)]` + `const _: () = assert!(size_of::<RectLayout>() == 16);` dan `offset_of!` asserts di `window_types.rs`.

- [ ] **Step 4: Jalankan unit test, Miri, dan Clippy untuk `windows-runtime`**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p windows-runtime && cargo +nightly miri test -p portable-executable -p windows-runtime && cargo clippy -p windows-runtime --all-targets -- -D warnings`
Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/src/lib.rs crates/windows-runtime/src/symbol_registry.rs crates/windows-runtime/src/window_types.rs
git commit -m "feat(windows-runtime): add 46 Wave 2B USER32/GDI32 symbols and Miri-pure window types"
```

---

### Task 2: `linux-host` — `CrashAltStackGuard`, Pluggable `ThreadSpawner`, dan Hook `image_loader`

**Files:**
- Modify: `crates/linux-host/src/crash_handler.rs`
- Modify: `crates/linux-host/src/thread_manager.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/image_loader.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `SymbolRegistry::wave_two_b()` dari Task 1.
- Produces:
  - `crash_handler::CrashAltStackGuard` + `pub fn install_current_thread_sigaltstack() -> Result<CrashAltStackGuard, HostError>` (`Drop` menonaktifkan `SS_DISABLE` lalu `sys_munmap`; method `pub fn disarm(self)` bila thread keluar lewat `sys_exit_thread`).
  - `pub type ThreadJoinFn = unsafe extern "C" fn(*mut u8);`
  - `pub type ThreadExitHook = extern "C" fn(u32) -> !;`
  - `pub struct SpawnedThreadHandle { pub os_handle: *mut u8, pub join_fn: Option<ThreadJoinFn> }`
  - `pub struct ThreadLaunchRequest { pub id: ThreadObjectId, pub done_event: NtSyncObjectId, pub peb_image_base: u64, pub tls_templates: Vec<StaticTlsTemplate>, pub stack_size_bytes: usize, pub start_routine: GuestThreadStart, pub parameter: *mut u8, pub callbacks_provider: ThreadCallbackProvider, pub exit_hook: ThreadExitHook }`
  - `pub trait ThreadSpawner: Send + Sync { fn spawn(&self, request: ThreadLaunchRequest) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError>; fn exit_current_thread(&self, _code: u32) -> !; }` (note: sediakan helper `pub fn run_child_bootstrap_and_return(bootstrap_ptr: *mut u8) -> u32` dan `pub fn finalize_thread_exit_without_os_exit(exit_code: u32)` agar `PosixThreadSpawner` tidak menduplikasi logika TLS/`THREAD_ATTACH`/`THREAD_DETACH`/FLS/`done_event`/`release_raw`!).
  - `pub struct RawCloneSpawner;` (implementasi default `clone()` + `CLONE_CHILD_CLEARTID`).
  - `pub fn ThreadControlBlock::new_for_external(...) -> Result<NonNull<Self>, HostError>` dan `pub fn ThreadControlBlock::set_join_handle(&self, os_handle: *mut u8, join_fn: ThreadJoinFn)` agar `PosixThreadSpawner` memasang `pthread_join` ke `wait_for_exit` / `release_raw`.
  - `pub struct BuiltinRegistration { pub name: &'static str, pub handle: ModuleHandle, pub resolver: BuiltinSymbolResolver }`
  - `pub struct RunnerOptions<'a> { pub trace_filter: TraceFilter, pub thread_spawner: Option<&'static dyn ThreadSpawner>, pub extra_builtins: &'a [BuiltinRegistration] }`
  - `pub fn inspect_executable_with_registry(pe_bytes: &[u8], out_fd: FileDescriptor, registry: &SymbolRegistry) -> Result<(), HostError>`
  - `pub fn load_and_run_executable_with_options(pe_bytes: &[u8], prefix_dir: &[u8], options: RunnerOptions<'_>) -> Result<i32, HostError>`
  - Pastikan `trace_named_call` di `win64_api.rs` bervisibilitas `pub fn` (untuk `user32_api.rs` & `gdi32_api.rs` di `wayland-runner`) dan `set_current_last_error` tersedia sebagai `pub fn set_last_error_code(code: u32)`.

- [ ] **Step 1: Tulis unit test yang gagal untuk `ThreadSpawner` kustom dengan `join_fn` dan `CrashAltStackGuard`**

Tambahkan di `crates/linux-host/src/thread_manager.rs`:
- `thread_control_block_uses_custom_join_fn_before_releasing_resources`: buat `ThreadControlBlock` dengan custom `join_fn` yang menandai `AtomicBool` `JOINED = true`, panggil `reap_all()`, pastikan `JOINED == true` (tidak menggantung pada `child_tid_futex`!).
- `raw_clone_spawner_runs_with_per_thread_sigaltstack`: jalankan `RawCloneSpawner::spawn` dan pastikan thread tetap menyelesaikan TLS & `done_event`.

Tambahkan di `crates/linux-host/src/crash_handler.rs`:
- `crash_handler_per_thread_altstack_install_and_drop_succeeds`: panggil `install_current_thread_sigaltstack()` lalu `drop` tanpa error.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p linux-host thread_manager crash_handler`
Expected: FAIL (`CrashAltStackGuard`, `ThreadSpawner`, `RawCloneSpawner`, `set_join_handle` belum ada).

- [ ] **Step 3: Implementasikan `CrashAltStackGuard`, `ThreadSpawner`/`RawCloneSpawner`, dan hook `image_loader.rs`**

Detail kunci:
- Di `ThreadControlBlock`: simpan `join_handle: AtomicPtr<u8>` dan `join_fn: Option<ThreadJoinFn>` (atau `AtomicUsize` untuk function pointer bila perlu mutasi pasca-spawn, dengan `Ordering::Release`/`Acquire` agar 100% bebas data race). Di `wait_for_exit` dan `release_raw(_, true)`, jika `join_fn` non-nol maka panggil `join_fn(handle)` sekali (`swap(null, AcqRel)` sehingga idempotent — **penting** karena `reap_all` memanggil `wait_for_exit` lalu `release_raw`!).
- Di `child_thread_trampoline` (`RawCloneSpawner`) dan helper `run_child_bootstrap_and_return`: pasang `CrashAltStackGuard` selama thread berjalan.
- Di `win64_api.rs`: `RuntimeState` menyimpan `thread_spawner: Option<&'static dyn ThreadSpawner>`. `win64_create_thread` memakai `spawner.unwrap_or(&RAW_CLONE_SPAWNER)`. `guest_thread_exit_hook` memanggil `finalize_thread_exit_without_os_exit(exit_code)` lalu `spawner.exit_current_thread(exit_code)` (untuk `RawCloneSpawner` memanggil `sys_exit_thread(0)`).
- Pertahankan fungsi lama `inspect_executable` dan `load_and_run_executable_filtered` sebagai wrapper tipis agar `win64-runner` tidak berubah perilaku sedikit pun.

- [ ] **Step 4: Jalankan test dan Clippy untuk `linux-host` dan `executable-runner`**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p linux-host -p executable-runner && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/src/crash_handler.rs crates/linux-host/src/thread_manager.rs crates/linux-host/src/win64_api.rs crates/linux-host/src/image_loader.rs crates/linux-host/src/lib.rs
git commit -m "feat(linux-host): add pluggable ThreadSpawner, join_fn, per-thread sigaltstack, and runner options"
```

---

### Task 3: Crate Baru `crates/wayland-runner` — `ffi.rs`, Protokol Wayland XML v7, `WaylandConnection`, dan `PosixThreadSpawner`

**Files:**
- Modify: `Cargo.toml`
- Create: `crates/wayland-runner/Cargo.toml`
- Create: `crates/wayland-runner/src/ffi.rs`
- Create: `crates/wayland-runner/src/wayland_protocol.rs`
- Create: `crates/wayland-runner/src/wayland_client.rs`
- Create: `crates/wayland-runner/src/posix_spawner.rs`
- Create: `crates/wayland-runner/src/main.rs` (kerangka minimal sementara agar binary compile & bisa menjalankan unit test modul di Task 3)

**Interfaces:**
- Consumes: `ThreadSpawner`, `ThreadLaunchRequest`, `ThreadControlBlock`, `run_child_bootstrap_and_return`, `finalize_thread_exit_without_os_exit` dari Task 2.
- Produces:
  - `ffi`: `DynamicLibrary` (`open`, `symbol`), `PthreadHandle` (`spawn`, `join`), `pthread_exit_now`.
  - `wayland_protocol`: `WlMessage` (24B), `WlInterface` (40B), `WlArgument` (8B), `WlRegistryListener`, `WlOutputListener`, `WlSeatListener`, `XdgWmBaseListener`, `XdgSurfaceListener`, `XdgToplevelListener`, `WL_MARSHAL_FLAG_DESTROY = 1`, `XdgShellInterfaces::init(wl_surface_iface, wl_seat_iface, wl_output_iface)`.
  - `wayland_client`:
    - `pub struct WaylandWindowHandle { pub display: *mut u8, pub surface: *mut u8, pub xdg_surface: *mut u8, pub xdg_toplevel: *mut u8, pub width: i32, pub height: i32, pub configured: bool, pub closed: bool }`
    - `pub struct WaylandConnection` dengan `connect() -> Result<Self, String>`, `display_ptr(&self) -> *mut u8`, `output_dimensions(&self) -> (i32, i32)`, `create_window(&mut self, title: &str, width: i32, height: i32) -> Result<Box<WaylandWindowHandle>, String>`, `destroy_window(&mut self, window: Box<WaylandWindowHandle>)`, `resize_window(&self, window: &mut WaylandWindowHandle, width: i32, height: i32)`, `roundtrip(&self) -> Result<(), String>`, `dispatch_pending(&self) -> Result<(), String>`.
  - `posix_spawner`: `pub static POSIX_THREAD_SPAWNER: PosixThreadSpawner;` implementasi `ThreadSpawner`.

**Nilai Protokol XML Terverifikasi Mesin (wajib dipakai persis):**
- Dari `/usr/share/wayland/wayland.xml` (`libwayland-client.so.0` mengekspor `wl_registry_interface`, `wl_compositor_interface`, `wl_surface_interface`, `wl_seat_interface`, `wl_pointer_interface`, `wl_keyboard_interface`, `wl_output_interface` langsung via `dlsym`):
  - `wl_display`: `[0] sync "n"`, `[1] get_registry "n"`
  - `wl_registry`: `[0] bind "usun"`
  - `wl_compositor`: `[0] create_surface "n"`
  - `wl_surface`: `[0] destroy ""`, `[6] commit ""`
  - `wl_output`: event `[0] geometry "iiiiissi"`, `[1] mode "uiii"`, `[2] done "2"`, `[3] scale "2i"`, `[4] name "4s"`, `[5] description "4s"`
  - `wl_seat`: event `[0] capabilities "u"`, `[1] name "2s"`
- Dari `/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml` (version `7`, semua bind di-clamp `advertised.min(7)`):
  - `xdg_wm_base` (4 req, 1 ev): `[0] destroy ""`, `[1] create_positioner "n"`, `[2] get_xdg_surface "no"`, `[3] pong "u"`; ev `[0] ping "u"`.
  - `xdg_surface` (5 req, 1 ev): `[0] destroy ""`, `[1] get_toplevel "n"`, `[2] get_popup "n?oo"`, `[3] set_window_geometry "iiii"`, `[4] ack_configure "u"`; ev `[0] configure "u"`.
  - `xdg_toplevel` (14 req, 4 ev): `[0] destroy ""`, `[1] set_parent "?o"`, `[2] set_title "s"`, `[3] set_app_id "s"`, `[4] show_window_menu "ouii"`, `[5] move "ou"`, `[6] resize "ouu"`, `[7] set_max_size "ii"`, `[8] set_min_size "ii"`, `[9] set_maximized ""`, `[10] unset_maximized ""`, `[11] set_fullscreen "?o"`, `[12] unset_fullscreen ""`, `[13] set_minimized ""`; ev `[0] configure "iia"`, `[1] close ""`, `[2] configure_bounds "4ii"`, `[3] wm_capabilities "5a"`.
  - Semua marshaling memakai `wl_proxy_marshal_array_flags(proxy, opcode, interface, version, flags, args)` dengan `union WlArgument` (8 byte) — nol varargs C.

- [ ] **Step 1: Tulis unit test yang gagal untuk ABI `wl_interface`, `PosixThreadSpawner`, dan `WaylandConnection`**

Tambahkan `#[cfg(test)]`:
- `wayland_protocol_abi_matches_libwayland_x86_64`: verifikasi `size_of::<WlMessage>() == 24`, `size_of::<WlInterface>() == 40`, `size_of::<WlArgument>() == 8`, jumlah request/event & signature string `xdg_wm_base`, `xdg_surface`, `xdg_toplevel` persis XML v7.
- `posix_thread_spawner_preserves_glibc_tls_and_joins_cleanly`: spawn 2 thread lewat `POSIX_THREAD_SPAWNER`, di dalam thread panggil fungsi glibc (`dlerror()`/`pthread_self()`) DAN baca/tulis `ThreadContext::current_thread_context()` (`GS` TEB), `sleep` 15 ms, lakukan `CloseHandle`-style early release, pastikan `ThreadManager::reap_all()` menunggu thread benar-benar selesai via `pthread_join`.
- `wayland_client_opens_configures_and_destroys_real_window`: jika `WAYLAND_DISPLAY` tersedia, `WaylandConnection::connect()` → `create_window("win64-test", 320, 240)` → pastikan `display != null`, `surface != null`, `configured == true`, `roundtrip()` sukses, lalu `destroy_window`. Uji juga error bersih saat `WAYLAND_DISPLAY=nonexistent-test-socket-999` (bukan panic).

- [ ] **Step 2: Buat `Cargo.toml` member + `crates/wayland-runner/Cargo.toml` + `src/` stub dan pastikan test gagal**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p wayland-runner`
Expected: FAIL (belum terimplementasi).

- [ ] **Step 3: Implementasikan `ffi.rs`, `wayland_protocol.rs`, `wayland_client.rs`, dan `posix_spawner.rs`**

Pastikan:
- `crates/wayland-runner/Cargo.toml` hanya bergantung pada `portable-executable`, `windows-runtime`, `linux-host`, dan `smallvec` (workspace). Tidak menambah dependensi crate baru.
- `wayland_client.rs` menginisialisasi `XdgShellInterfaces` dengan `OnceLock` menggunakan pointer `wl_surface_interface`, `wl_seat_interface`, `wl_output_interface` hasil `dlsym`.
- Pada `create_window`: `create_surface` → `get_xdg_surface` → `add_listener` → `get_toplevel` → `add_listener` → `set_title` → `set_app_id` → `wl_surface.commit` → loop `wl_display_roundtrip` hingga `configured == true` (atau batas aman 4 roundtrip agar tidak hang pada compositor headless).
- Pada `posix_spawner.rs`: gunakan `pthread_create` + `pthread_join` + `pthread_exit(null)` (bukan `sys_exit_thread`). Di trampoline thread POSIX: pasang `CrashAltStackGuard`, jalankan `run_child_bootstrap_and_return(arg)` (tidak pernah menyentuh register `FS`!), lalu `finalize_thread_exit_without_os_exit(code)` dan `return null`.

- [ ] **Step 4: Jalankan unit test dan Clippy untuk `wayland-runner`**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p wayland-runner && cargo clippy -p wayland-runner --all-targets -- -D warnings`
Expected: PASS, 0 warning, window Wayland nyata terbuka/configure/tertutup bersih pada `WAYLAND_DISPLAY=wayland-1`.

- [ ] **Step 5: Commit Task 3**

```bash
git add Cargo.toml crates/wayland-runner/
git commit -m "feat(wayland-runner): add libwayland-client XML v7 bindings, WaylandWindow, and PosixThreadSpawner"
```

---

### Task 4: Builtin `USER32.dll` (25), `GDI32.dll` (21), dan CLI `win64-wayland-runner`

**Files:**
- Create: `crates/wayland-runner/src/user32_api.rs`
- Create: `crates/wayland-runner/src/gdi32_api.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `WindowRegistry`, `RectLayout`, `WindowHandle`, `SymbolRegistry::wave_two_b()` (Task 1), `BuiltinRegistration`, `RunnerOptions`, `inspect_executable_with_registry`, `load_and_run_executable_with_options`, `trace_named_call`, `set_last_error_code` (Task 2), `WaylandConnection`, `POSIX_THREAD_SPAWNER` (Task 3).
- Produces:
  - `pub const BUILTIN_USER32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0006);`
  - `pub const BUILTIN_GDI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0007);`
  - `pub fn resolve_user32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>`
  - `pub fn resolve_gdi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>`
  - `pub fn lookup_wayland_window_ptrs(hwnd: u64) -> Option<(*mut u8, *mut u8)>` (mengembalikan `(wl_display*, wl_surface*)` asli untuk `vulkan-1.dll` di **Wave 2C**!).
  - `pub fn pump_wayland_events()` (dipakai `CreateWindowExW` dan nantinya `vkQueuePresentKHR` di Wave 2C).
  - CLI `win64-wayland-runner inspect <file>` dan `win64-wayland-runner run [--prefix=<dir>] [--trace-symbols|--trace-module=<csv>] <exe>`.

**Perilaku Spesifik Simbol:**
- `USER32.dll` (25):
  - `SetRect`/`OffsetRect`/`AdjustWindowRectEx`: aman terhadap pointer null dan memakai `saturating_add`/`saturating_sub`.
  - `RegisterClassExW` → atom non-nol; `CreateWindowExW` → wajib class terdaftar, membuat `WaylandWindow` nyata (fallback aman jika koneksi Wayland gagal pada mode headless test? Tidak — di jalur runtime nyata kembalikan `0` + error log; untuk unit test internal sediakan jalur inject koneksi).
  - `DestroyWindow` → tutup `WaylandWindow` & tandai mati; `IsWindow` → `1` hanya bila hidup.
  - `GetClientRect`/`GetWindowRect`/`MoveWindow`/`SetWindowPos`/`GetWindowLongW`/`GetWindowLongPtrA`/`SetWindowLongW`/`GetMenu`/`GetForegroundWindow`/`DefWindowProcW`.
  - Display & monitor (`EnumDisplaySettingsW`, `ChangeDisplaySettingsExW`, `EnumDisplayMonitors`, `MonitorFromPoint`, `GetMonitorInfoW`, `GetDisplayConfigBufferSizes`, `QueryDisplayConfig`, `DisplayConfigGetDeviceInfo`): memakai ukuran output dari `WaylandConnection::output_dimensions()` (default `1920x1080` bila compositor belum mengirim mode).
- `GDI32.dll` (21):
  - `CreateCompatibleDC` → handle sintetis non-nol unik; `DeleteDC` → `1` bila valid.
  - 19 `D3DKMT*` → mengembalikan `STATUS_NOT_SUPPORTED` (`0xC000_00BB`) / `STATUS_INVALID_PARAMETER` (`0xC000_000D`) atau `STATUS_SUCCESS` (`0`) secara konsisten untuk `Close`/`Destroy*` agar DXVK selalu memilih backend Vulkan tanpa crash.

- [ ] **Step 1: Tulis unit test yang gagal untuk `user32_api.rs` dan `gdi32_api.rs`**

Tambahkan `#[cfg(test)]`:
- `user32_handles_null_invalid_destroyed_hwnd_and_rect_edges`: uji `SetRect(null, ...) == 0`, `OffsetRect(null, 1, 1) == 0`, `AdjustWindowRectEx(null, ...) == 0`, `OffsetRect` dekat `i32::MAX`, `IsWindow(0) == 0`, `DestroyWindow(0xDEAD) == 0`, `GetClientRect(0, &mut r) == 0`, `CreateWindowExW` dengan class tak terdaftar mengembalikan `0`.
- `user32_and_gdi32_resolve_all_forty_six_wave_two_b_symbols`: verifikasi setiap 25 simbol `user32.dll` dan 21 simbol `gdi32.dll` di `WAVE_TWO_B_SYMBOLS` mengembalikan `Some(addr != 0)` dari `resolve_user32_symbol`/`resolve_gdi32_symbol`.
- `gdi32_dc_lifecycle_and_d3dkmt_return_safe_status`: uji `CreateCompatibleDC` → `DeleteDC` dan seluruh 19 `D3DKMT*` mengembalikan nilai status aman tanpa dereference pointer null.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p wayland-runner`
Expected: FAIL (`user32_api` / `gdi32_api` belum ada).

- [ ] **Step 3: Implementasikan `user32_api.rs`, `gdi32_api.rs`, dan `main.rs`**

Gunakan `Mutex` dari `std::sync` (dengan `lock().unwrap_or_else(|e| e.into_inner())` — nol `.unwrap()`!) untuk state global `WaylandConnection` + `WindowRegistry` di dalam `crates/wayland-runner` saja. Gunakan `#[repr(C)]` fixed-width + `const` assertion untuk `WndClassExWLayout`, `DevModeWLayout` (jika dipakai), `MonitorInfoLayout` (`40` byte), dan `RectLayout`.

Pada `main.rs`:
- `inspect <file>`: panggil `inspect_executable_with_registry(&bytes, FileDescriptor::STANDARD_OUTPUT, &SymbolRegistry::wave_two_b())`.
- `run [--prefix=<dir>] [--trace-symbols|--trace-module=<csv>] <exe>`: panggil `load_and_run_executable_with_options` dengan `thread_spawner: Some(&POSIX_THREAD_SPAWNER)` dan `extra_builtins: &[user32, gdi32]`.

- [ ] **Step 4: Jalankan unit test & Clippy `wayland-runner`**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo test -p wayland-runner && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS, 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/wayland-runner/src/user32_api.rs crates/wayland-runner/src/gdi32_api.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): implement builtin USER32 (25), GDI32 (21), and win64-wayland-runner CLI"
```

---

### Task 5: Verifikasi End-to-End, Audit DXVK, dan Audit `AGENTS.md`

**Files:**
- Modify (jika perlu hanya bila ditemukan masalah selama verifikasi): dokumentasi singkat hasil audit Wave 2B di `docs/superpowers/reports/2026-12-29-milestone2-wave2b-report.md`.

- [ ] **Step 1: Build release kedua binary dan periksa isolasi ELF statis `win64-runner`**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo build --release -p executable-runner -p wayland-runner && \
ls -lh target/release/win64-runner target/release/win64-wayland-runner && \
file target/release/win64-runner target/release/win64-wayland-runner && \
readelf -d target/release/win64-runner | head -n 20
```
Expected: `win64-runner` tetap statis ELF64 (~`412K`, nol dynamic section); `win64-wayland-runner` terbuild bersih.

- [ ] **Step 2: Jalankan `win64-wayland-runner inspect` pada DXVK asli**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
./target/release/win64-wayland-runner inspect /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/dxgi.dll | tail -n 5 && \
./target/release/win64-wayland-runner inspect /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/d3d11.dll | grep -E "MISSING|Summary:|Directories:"
```
Expected:
- `dxgi.dll`: **`Summary: 199 ready, 0 missing`**, `Directories: exports=5, tls=present, pdata=7653`
- `d3d11.dll`: **`[MISSING] dxgi.dll!CreateDXGIFactory1`**, **`Summary: 199 ready, 1 missing`**, `Directories: exports=4, tls=present, pdata=10971`

- [ ] **Step 3: Jalankan seluruh suite test, Miri, Clippy, dan audit statis `AGENTS.md`**

Run:
```bash
cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && \
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
! rg -n '#!?\[allow\(' crates/ && \
! rg -n '\.unwrap\(|\.expect\(' crates/ && \
! rg -n -i 'dolphin|shadow' crates/ --glob '!*tests*' || true
```
Pastikan juga secara manual:
- Semua berkas `.rs` baru memiliki baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026`.
- Empat crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) memiliki nol dependensi ke `std`, `libc`, `wayland`, atau `vulkan` (cek `Cargo.toml` masing-masing).
- Tidak ada hit `dolphin`/`shadow` di luar header copyright dan tes negatif.

- [ ] **Step 4: Tulis laporan ringkas Wave 2B dan commit**

```bash
git add docs/superpowers/reports/2026-12-29-milestone2-wave2b-report.md
git commit -m "docs(m2-wave2b): record Wave 2B verification report and DXVK 199/0 & 199/1 audit"
```
