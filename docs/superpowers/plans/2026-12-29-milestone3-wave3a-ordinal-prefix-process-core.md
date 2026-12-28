# Milestone 3 — Wave 3A (Loader Ordinal, Prefix Tipis, Proses & OS Core) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menyelesaikan fondasi Wave 3A untuk Milestone 3 (`StarRail.exe`): resolusi impor ordinal, prioritas builtin-over-disk (termasuk basename extraction), infrastruktur `TracedStub`, dual-mode prefix (`drive_c/`, drive non-`Z:`, sync `Fonts/`, `DXVK_STATE_CACHE_PATH`), `CreateProcessW` dengan jembatan event `/dev/ntsync` + emulasi parent opt-in `steam.exe`, serta penuntasan seluruh simbol OS Wave 3A (`kernel32` 247, `ntdll` 4, `advapi32` 51, `shell32` 6, `shlwapi` 18, `bcrypt` 1, `version` 3, `setupapi` 6, `normaliz` 2, plus stub dingin `wldap32` 16 ordinal, `dbghelp` 1, `powrprof` 1, `wlanapi` 6, `iphlpapi` 14).

**Architecture:** Logika domain murni bebas syscall (`DriveMap`, `CompatOptions`, resolusi ordinal `SymbolRegistry`, ekstraksi basename `BuiltinModuleRegistry`, varian handle baru) ditempatkan di `windows-runtime` (`#![no_std]`, lulus Miri). Lapisan syscall Linux, `TracedStub`, `HostFilesystem` dual-mode, `ProcessManager`/`ProcessSpawner`, dan modul builtin OS berada di `linux-host` (`#![no_std]`, nol `libc`). Kedua runner (`executable-runner` statis dan `wayland-runner` grafis) memaparkan flag CLI/env generik identik, dengan `wayland-runner` menyuntikkan `PosixProcessSpawner` berbasis `posix_spawn` agar aman pada proses multi-thread Vulkan/Wayland.

**Tech Stack:** Rust (`#![no_std]` pada 4 crate inti + `std`/`dlopen` hanya di `crates/wayland-runner`), `smallvec`, `/dev/ntsync`, Linux raw syscalls, `posix_spawn` (glibc di `wayland-runner`), `clang` + `lld-link` freestanding untuk fixture PE64 Wave 3A, Miri nightly, Clippy `-D warnings`.

**Spec:** `docs/superpowers/specs/2026-12-29-milestone3-starrail-design.md` (commit `8841770`)

## Global Constraints

- **Isolasi Repositori:** Dilarang memodifikasi atau menyalin kode dari repositori saudara `dolphin-proton`.
- **Penamaan & Header Copyright:** Setiap berkas `.rs` wajib diawali persis baris 1 `// Copyright (c) budicuy by dolphin developer 2026`. Nol kata `dolphin` atau `shadow` (case-insensitive) pada kode, komentar (selain baris 1), `Cargo.toml`, nama binary, maupun output CLI.
- **Lint & Keamanan Memori:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`, nol `.expect()`, `dead_code = "deny"`, `clippy -D warnings`, tanpa menambah `clippy::pedantic`.
- **Isolasi `#![no_std]` & Miri:** 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib tetap 100% `#![no_std]`, bebas `std`/`libc`/`wayland`/`vulkan`; `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test`. Nol penambahan crate eksternal baru di `Cargo.lock` (tetap *offline-clean*).
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]`, struct ABI `#[repr(C)]` fixed-width + `const` `size_of`/`offset_of!` asserts, fungsi `extern "win64"` fixed-width (tanpa `usize`/`isize`), `enum` pengganti parameter `bool` berderet, `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance, `SmallVec` inline-first, Linux kernel-doc + `// SAFETY:` di atas setiap blok `unsafe`.
- **Lingkup Target:** Sinkronisasi hanya `/dev/ntsync` (tanpa Fsync/Esync), grafis hanya Wayland (tanpa X11), tanpa hardcode nama game (`"StarRail.exe"`), dan jangan commit biner game/Windows/DXVK berhak cipta.

## Review Focus

1. **Kompatibilitas mode flat M1/M2 saat `--prefix` / `WIN64_PREFIX` tidak diberikan:** Runner tidak boleh membuat folder `drive_c/` atau symlink `Fonts/` di dalam direktori fixture/build bila `--prefix` tidak diminta; seluruh test M1/M2 harus tetap lulus tanpa efek samping disk. *(Diuji di Task 2 & Task 6.)*
2. **Symlink melingkar atau direktori tak terbaca saat sinkronisasi `Fonts/`:** `sync_system_fonts()` harus menelusuri direktori font secara non-rekursif/terbatas (atau mendeteksi symlink direktori via `lstat` tanpa mengikutinya), mengabaikan entri yang sudah ada, dan tidak pernah loop tak hingga maupun gagal total saat satu folder font tidak ada izin baca. *(Diuji di Task 2.)*
3. **Pemuatan DLL dengan path penuh yang menabrak nama builtin (mis. `D:\HSR\StarRail_Data\Plugins\x86_64\vulkan-1.dll`):** `ModuleLoader::load_library_inner` wajib mengekstrak *basename* sebelum memeriksa `BuiltinModuleRegistry`, sehingga file decoy di disk tidak pernah membajak `vulkan-1.dll` atau DLL sistem builtin. *(Diuji di Task 1, Task 2, & Task 6.)*
4. **Penolakan tegas huruf drive `Z:` dan path traversal `..` pada pemetaan multi-drive:** `DriveMap` wajib menolak `--drive=Z=...`, menolak akses `Z:\...`, dan mencegah `D:\a\..\..\etc\passwd` keluar dari root mapping drive `D:`. *(Diuji di Task 1 & Task 2.)*
5. **Penggunaan ulang slot / double-wait / `CloseHandle` dini pada handle `CreateProcessW`:** Menutup handle proses anak sebelum anak selesai atau memanggil `WaitForSingleObject` dua kali tidak boleh membocorkan fd `/dev/ntsync`, menimpa status exit, atau memicu use-after-free/zombie yang tak ter-reap. *(Diuji di Task 3 & Task 6.)*

---

## Peta Berkas Wave 3A

- **Modifikasi `crates/windows-runtime/`:**
  - `src/lib.rs` — ekspor modul baru `compat_config`.
  - `src/path.rs` — `DriveLetter`, `DriveMapping`, `DriveMap`, `ResolvedWindowsPath`, `resolve_windows_path_with_drives`, `host_path_to_windows_path`.
  - `src/compat_config.rs` *(baru)* — `PrefixMode`, `CompatOptions`, `parse_drive_spec`, `CompatConfigError`.
  - `src/module_table.rs` — `BuiltinPriority`, `extract_module_basename`, `BuiltinModuleRegistry::find_by_path_or_name`.
  - `src/symbol_registry.rs` — `OrdinalSymbolEntry`, `resolve_ordinal`, `SymbolRegistry::wave_three_a()`, `audit_imports` mendukung `SymbolLookup::Ordinal`.
  - `src/nt_types.rs` & `src/handle_table.rs` — `ProcessObjectId`, `FindSearchId`, `FileMappingId`, varian `HandleEntry::{ChildProcess, FindSearch, FileMapping}`.
- **Modifikasi & Penambahan `crates/linux-host/`:**
  - `src/lib.rs` — ekspor `compat_config`, `process_manager`, `traced_stub`, `kernel32_wave3a`, `os_builtins_wave3a`.
  - `src/syscall.rs` — tambah `sys_symlinkat`, `sys_lstat`, `sys_unlinkat`, `sys_renameat`, `sys_ftruncate`, `sys_getrandom`, `sys_pipe2`, `sys_wait4`, `sys_fork`, `sys_execve`, `sys_dup2`, `sys_readlinkat`, `StatLayout` fixed-width.
  - `src/traced_stub.rs` *(baru)* — `StubReturnKind`, `TracedStubEntry`, makro `define_traced_stub!`, logging `[STUB]` terdeduplikasi + terintegrasi `TraceFilter`.
  - `src/filesystem.rs` — `HostFilesystem` dual-mode (`new_flat` / `new_thin_prefix`), `initialize_thin_prefix`, `sync_system_fonts`, `resolve_drive_and_path`, `host_path_to_windows_path`, `list_directory_entries`, `open_find_search`.
  - `src/module_loader.rs` — ekstraksi basename + prioritas `OverrideDisk`, `GetProcAddress` ordinal (`< 0x10000`), `full_path_utf16` asli dari `DriveMap`, `set_dll_directory`.
  - `src/process_manager.rs` *(baru)* — `ProcessSpawner` trait, `ProcessSpawnRequest`, `SpawnedProcess`, `ProcessManager`, struct ABI fixed-width (`StartupInfoWLayout`, `ProcessInformationLayout`, `ProcessEntry32WLayout`, `ModuleEntry32WLayout`, `ThreadEntry32Layout`, `SystemProcessInformationLayout`), sintesis parent opt-in `Toolhelp32` + `NtQuerySystemInformation`.
  - `src/kernel32_wave3a.rs` *(baru)* — implementasi & resolusi 247 simbol tambahan `kernel32.dll` (hot-path fungsional + `traced_stub` dingin) & registrasi ke `resolve_kernel32_symbol`.
  - `src/os_builtins_wave3a.rs` *(baru)* — perluasan `advapi32` (+51 incl. in-memory registry & `CryptGenRandom`), `version` (+3), `setupapi` (+6), `ntdll` (+4), serta modul builtin baru `shell32`, `shlwapi`, `bcrypt`, `normaliz`, `wldap32` (16 ordinal), `dbghelp`, `powrprof`, `wlanapi`, `iphlpapi`.
  - `src/win64_api.rs`, `src/dxvk_support_api.rs`, `src/image_loader.rs` — hubungkan `CompatOptions`, `DriveMap`, `ProcessManager`, `ProcessSpawner`, `RunnerOptions`, & seluruh builtin Wave 3A.
- **Modifikasi `crates/executable-runner/` & `crates/wayland-runner/`:**
  - `crates/executable-runner/src/cli.rs` & `src/main.rs` — flag `--prefix`, `--drive`, `--emulate-parent-process`, `--block-first-net-req`, `--stub-wintrust`, `SymbolRegistry::wave_three_a()`.
  - `crates/wayland-runner/src/posix_spawner.rs` & `src/ffi.rs` — `PosixProcessSpawner` (`posix_spawn` + monitor thread `waitpid` → NTSync event).
  - `crates/wayland-runner/src/main.rs` — CLI/env generik + `PosixProcessSpawner` + `SymbolRegistry::wave_three_a()`.
- **Fixture & Uji E2E Wave 3A:**
  - `fixtures/windows-m3/wave3a_prefix_process_test.c` & `fixtures/windows-m3/wave3a_child_helper.c` *(baru)*.
  - `crates/executable-runner/tests/end_to_end.rs` & `crates/wayland-runner/src/main.rs` (unit/integration tests).

---

### Task 1: Fondasi `windows-runtime` Wave 3A — Ordinal, `DriveMap`, `CompatOptions`, Basename Builtin, & Registri Simbol (Miri-verified)

**Files:**
- Create: `crates/windows-runtime/src/compat_config.rs`
- Modify: `crates/windows-runtime/src/lib.rs`
- Modify: `crates/windows-runtime/src/path.rs`
- Modify: `crates/windows-runtime/src/module_table.rs`
- Modify: `crates/windows-runtime/src/symbol_registry.rs`
- Modify: `crates/windows-runtime/src/nt_types.rs`
- Modify: `crates/windows-runtime/src/handle_table.rs`

**Interfaces:**
- Consumes: `portable_executable::{ImportTable, SymbolLookup, VirtualAddress}`
- Produces:
  - `windows_runtime::path::{DriveLetter, DriveMapping, DriveMap, ResolvedWindowsPath, resolve_windows_path_with_drives, host_path_to_windows_path}` (`DriveLetter::new(byte: u8) -> Result<Self, PathError>` menolak `Z`/`z`; `DriveMap::flat_legacy(root: &[u8])` dan `DriveMap::thin_prefix(prefix_root: &[u8])` dengan `add_drive(letter: DriveLetter, host_root: &[u8]) -> Result<(), PathError>`, `logical_drives_bitmask() -> u32`)
  - `windows_runtime::compat_config::{PrefixMode, CompatOptions, CompatConfigError, parse_drive_spec}` (`CompatOptions { prefix_mode: PrefixMode, parent_process_name: Option<SmallVec<[u8; 64]>>, block_first_net_req: bool, stub_wintrust: bool }`)
  - `windows_runtime::module_table::{BuiltinPriority, extract_module_basename, BuiltinModuleRegistry::find_by_path_or_name}`
  - `windows_runtime::symbol_registry::{OrdinalSymbolEntry, SymbolRegistry::resolve_ordinal, SymbolRegistry::wave_three_a}`
  - `windows_runtime::nt_types::{ProcessObjectId, FindSearchId, FileMappingId}` (`#[repr(transparent)]` newtype `u32`, `size_of == 4`)
  - `windows_runtime::handle_table::HandleEntry::{ChildProcess(ProcessObjectId), FindSearch(FindSearchId), FileMapping(FileMappingId)}`

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk seluruh komponen Task 1**

Tambahkan test baru pada masing-masing modul:
- Di `crates/windows-runtime/src/path.rs`:
  - `drive_map_thin_prefix_resolves_c_d_and_rejects_z_and_traversal`: uji `DriveLetter::new(b'Z') == Err(PathError::UnsupportedDrive)`, `DriveMap::thin_prefix(b"/tmp/pfx")` memetakan `C:\windows\Fonts\a.ttf` ke `drive_c`, `D:\HSR\StarRail.exe` ke root `D:`, menolak `D:\a\..\..\etc\passwd` dengan `Err(PathError::TraversalOutsidePrefix)`, `logical_drives_bitmask()` mengembalikan bit `C` (`1 << 2`) + `D` (`1 << 3`) dan bit `Z` (`1 << 25`) adalah `0`, serta `host_path_to_windows_path(b"/mnt/game/StarRail.exe")` mengembalikan `"D:\\StarRail.exe"`.
- Di `crates/windows-runtime/src/compat_config.rs`:
  - `compat_config_parse_drive_spec_accepts_non_z_and_rejects_z_or_empty`: `parse_drive_spec("D=/mnt/game")` → `Ok((DriveLetter('D'), b"/mnt/game"))`, `parse_drive_spec("Z=/")` → `Err(CompatConfigError::ForbiddenDriveZ)`, `parse_drive_spec("D=")` → `Err(CompatConfigError::EmptyDrivePath)`.
- Di `crates/windows-runtime/src/module_table.rs`:
  - `builtin_module_registry_extracts_basename_from_full_windows_and_unix_paths`: `extract_module_basename(r"D:\HSR\StarRail_Data\Plugins\x86_64\vulkan-1.dll") == "vulkan-1.dll"` dan `registry.find_by_path_or_name(r"D:\HSR\StarRail_Data\Plugins\x86_64\VULKAN-1.DLL")` mengembalikan handle builtin `vulkan-1.dll`.
- Di `crates/windows-runtime/src/symbol_registry.rs`:
  - `symbol_registry_wave_three_a_resolves_ordinals_and_starrail_symbols`: `SymbolRegistry::wave_three_a()` meresolusi `("wldap32.dll", 14)` & `("wldap32.dll", 301)` lewat `resolve_ordinal`, `audit_imports` menandai `wldap32.dll!#14` sebagai `SymbolStatus::Ready(_)`, dan seluruh simbol inti `StarRail.exe` (`kernel32.dll` 29 simbol + `ntdll.dll!NtQuerySystemInformation` + `bcrypt.dll!BCryptGenRandom` + `shell32.dll!SHGetKnownFolderPath`) berstatus `Ready`.
- Di `crates/windows-runtime/src/handle_table.rs`:
  - `handle_table_child_process_find_search_and_mapping_lifecycle_succeeds`: insert, lookup, remove, dan anti-aliasing double-close untuk `ChildProcess`, `FindSearch`, dan `FileMapping`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal kompilasi/fail (RED)**

Run: `cargo test -p windows-runtime`
Expected: FAIL (tipe & fungsi baru belum didefinisikan).

- [ ] **Step 3: Implementasikan tipe, fungsi, dan tabel simbol Wave 3A di `crates/windows-runtime/`**

1. `crates/windows-runtime/src/path.rs`:
   - Definisikan `#[repr(transparent)] pub struct DriveLetter(u8)` (menyimpan huruf besar `'A'..='Y'`, menolak `'Z'`/`'z'` dan non-ASCII-alphabetic) + `const _: () = assert!(core::mem::size_of::<DriveLetter>() == 1);`.
   - Definisikan `DriveMapping`, `DriveMap` (`SmallVec<[DriveMapping; 4]>` + `default_drive: DriveLetter`), `ResolvedWindowsPath { drive: DriveLetter, segments: RelativePathSegments }`.
   - Implementasikan `DriveMap::flat_legacy(root: &[u8])`, `DriveMap::thin_prefix(prefix_root: &[u8])` (mendaftarkan `C:` → `<prefix_root>/drive_c`), `add_drive`, `find_drive`, `logical_drives_bitmask`, `resolve_windows_path_with_drives`, dan `host_path_to_windows_path` (memilih kecocokan prefix drive terpanjang dengan batas segmen `/` agar `/mnt/game2` tidak cocok dengan `/mnt/game`).
   - Pertahankan `translate_windows_path` publik utuh tanpa memecahkan pemanggil M1/M2.
2. `crates/windows-runtime/src/compat_config.rs` & ekspor di `src/lib.rs`:
   - Implementasikan `PrefixMode` (`FlatLegacy`, `ThinPrefix`), `CompatConfigError`, `CompatOptions` (`Default`: `FlatLegacy`, `None`, `false`, `false`), dan `parse_drive_spec`.
3. `crates/windows-runtime/src/module_table.rs`:
   - Tambahkan `BuiltinPriority { OverrideDisk }`, `extract_module_basename(raw_name: &str) -> &str` (memotong di posisi terakhir `\` atau `/`), dan `BuiltinModuleRegistry::find_by_path_or_name(&self, name_or_path: &str) -> Option<&BuiltinModuleEntry>`.
4. `crates/windows-runtime/src/nt_types.rs` & `src/handle_table.rs`:
   - Tambahkan newtype `ProcessObjectId(pub u32)`, `FindSearchId(pub u32)`, `FileMappingId(pub u32)` beserta `const` `size_of == 4` asserts dan varian `HandleEntry::{ChildProcess, FindSearch, FileMapping}`.
5. `crates/windows-runtime/src/symbol_registry.rs`:
   - Tambahkan `OrdinalSymbolEntry { pub id: SymbolId, pub library: &'static str, pub ordinal: u16, pub canonical_name: &'static str }`, field `ordinal_entries: &'static [OrdinalSymbolEntry]` di `SymbolRegistry`, metode `resolve_ordinal(&self, lowercase_library: &str, ordinal: u16) -> Option<SymbolId>`, dan perbarui `audit_imports` agar `SymbolLookup::Ordinal(ord)` mengecek `self.resolve_ordinal(...)`.
   - Tambahkan `WAVE_THREE_A_SYMBOLS` (seluruh 241 simbol Wave 2B + semua simbol Wave 3A: `kernel32` +247, `ntdll` +5 incl. `RtlDllShutdownInProgress`, `advapi32` +51, `shell32` 6, `shlwapi` 18, `bcrypt` 1, `version` +3, `setupapi` +6, `normaliz` 2, `dbghelp` 1, `powrprof` 1, `wlanapi` 6, `iphlpapi` 14) dan `WAVE_THREE_A_ORDINALS` (`wldap32.dll` 16 ordinal `#14, #26, #27, #41, #46, #79, #117, #127, #133, #142, #145, #147, #167, #208, #216, #301`), serta konstruktor `SymbolRegistry::wave_three_a()`. Pastikan tidak ada duplikat `(library, name)` maupun `(library, ordinal)` dengan satu test invariannya.

- [ ] **Step 4: Verifikasi unit test, Miri, dan Clippy untuk `windows-runtime`**

Run:
```bash
cargo test -p windows-runtime && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: Seluruh unit test PASS, seluruh Miri test PASS tanpa UB/leak, Clippy 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/
git commit -m "feat(windows-runtime): add ordinal registry, non-Z DriveMap, CompatOptions, and Wave 3A symbol table"
```

---

### Task 2: `linux-host` — Infrastruktur `TracedStub`, Prioritas Builtin-Over-Disk + Basename, & `HostFilesystem` Dual-Mode Prefix

**Files:**
- Create: `crates/linux-host/src/traced_stub.rs`
- Modify: `crates/linux-host/src/lib.rs`
- Modify: `crates/linux-host/src/syscall.rs`
- Modify: `crates/linux-host/src/filesystem.rs`
- Modify: `crates/linux-host/src/module_loader.rs`
- Modify: `crates/linux-host/src/win64_api.rs` (hanya penyesuaian `GetProcAddress` ordinal + helper `SetDllDirectoryW` hook)

**Interfaces:**
- Consumes: Task 1 (`DriveMap`, `DriveLetter`, `PrefixMode`, `extract_module_basename`, `BuiltinModuleRegistry::find_by_path_or_name`)
- Produces:
  - `linux_host::traced_stub::{StubReturnKind, log_traced_stub_once, define_traced_stub}` (makro `define_traced_stub!(fn_name, "dll", "Symbol", StubReturnKind::...)` menghasilkan `extern "win64" fn(...) -> u64` unik dengan deduplikasi `AtomicBool` per-simbol yang mencetak `[STUB] <dll>!<simbol> (first call, returning 0x<val>)` ke stderr)
  - `linux_host::filesystem::{HostFilesystem::new_with_drives, HostFilesystem::initialize_thin_prefix, HostFilesystem::sync_system_fonts, HostFilesystem::drive_map, HostFilesystem::host_path_to_windows_path, HostFilesystem::list_directory_entries, DirectoryEntryKind, DirectoryEntryInfo}`
  - `linux_host::syscall::{StatLayout, sys_lstat, sys_symlinkat, sys_readlinkat, sys_unlinkat, sys_renameat, sys_ftruncate, sys_getrandom, sys_pipe2, sys_wait4, sys_fork, sys_execve, sys_dup2, AT_REMOVEDIR, S_IFMT, S_IFDIR, S_IFLNK, S_IFREG}`
  - `linux_host::module_loader::{ModuleLoader::set_dll_directory, ModuleLoader::load_executable_bytes_with_path}`

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk `traced_stub`, `filesystem` dual-mode, dan `module_loader` basename/ordinal**

Tambahkan test di:
- `crates/linux-host/src/traced_stub.rs`:
  - `traced_stub_first_call_flag_and_return_values_behave_deterministically`: verifikasi pengembalian `Zero(0)`, `One(1)`, `ErrorCallNotImplemented(120)` + `SetLastError`, `ENotImpl(0x8000_4001)`, dan `AtomicBool` transisi `false -> true` hanya sekali.
- `crates/linux-host/src/filesystem.rs`:
  - `host_filesystem_flat_legacy_has_zero_side_effects_on_dir`: buat direktori temporer, konstruksi `HostFilesystem::new(dir)` (flat mode), pastikan `drive_c/` dan `Fonts/` **tidak dibuat**.
  - `host_filesystem_thin_prefix_creates_layout_maps_non_z_and_syncs_fonts_safely`: konstruksi `HostFilesystem::new_with_drives` dalam mode `ThinPrefix` + `D:` → folder game, panggil `initialize_thin_prefix()`, jalankan `sync_system_fonts_from_sources` pada sumber font tiruan yang mengandung 1 file `.ttf` valid + 1 symlink melingkar (`loop -> .`) + 1 folder tak ada → pastikan `drive_c/windows/system32`, `drive_c/windows/Fonts`, `drive_c/users/player/AppData/LocalLow`, `dxvk_cache` terbentuk, `.ttf` ter-symlink, symlink melingkar diabaikan tanpa hang, `C:\windows\Fonts\test.ttf` & `D:\game.dat` terselesaikan, dan `Z:\etc\passwd` gagal `ENOENT`.
- `crates/linux-host/src/module_loader.rs`:
  - `module_loader_builtin_overrides_disk_dll_even_with_full_path_and_resolves_ordinal`: daftarkan modul builtin `probe_override.dll` yang mendukung `SymbolLookup::Ordinal(42)`, letakkan file decoy `probe_override.dll` di direktori `D:\sub\`, panggil `load_library(r"D:\sub\probe_override.dll")` → wajib mengembalikan handle builtin (bukan memuat file decoy!) dan `get_proc_address(handle, SymbolLookup::Ordinal(42))` mengembalikan alamat simbol builtin.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host`
Expected: FAIL (modul `traced_stub` dan API baru belum ada).

- [ ] **Step 3: Implementasikan `syscall`, `traced_stub`, `filesystem` dual-mode, dan perbaikan `module_loader`**

1. `crates/linux-host/src/syscall.rs`:
   - Tambahkan `#[repr(C)] StatLayout` (x86_64 Linux `struct stat`, `144` byte fixed-width + `const` `size_of == 144` & `offset_of!` untuk `st_mode@24`, `st_size@48`, `st_mtim_sec@88`) dan raw syscall wrapper: `sys_lstat` (nr 6), `sys_pipe2` (nr 293), `sys_dup2` (nr 33), `sys_fork` (nr 57), `sys_execve` (nr 59), `sys_wait4` (nr 61), `sys_ftruncate` (nr 77), `sys_renameat` (nr 264), `sys_unlinkat` (nr 263), `sys_symlinkat` (nr 266), `sys_readlinkat` (nr 267), `sys_getrandom` (nr 318). Semua dengan `// SAFETY:` dan Linux kernel-doc.
2. `crates/linux-host/src/traced_stub.rs`:
   - Implementasikan `StubReturnKind` (`Zero`, `One`, `Win32Error(u32)`, `Hresult(u32)`), helper `log_traced_stub(dll, symbol, return_val, first_call_flag: &AtomicBool)` yang menulis `[STUB] <dll>!<symbol> (first call, returning 0x<hex>)\n` pada panggilan pertama (atau setiap panggilan bila `TraceFilter` cocok dengan `dll`), dan makro `define_traced_stub!` (0 `#[allow]`, kompatibel `dead_code = "deny"` karena setiap fungsi direferensikan di tabel resolver modulnya).
3. `crates/linux-host/src/filesystem.rs`:
   - Simpan `drive_map: DriveMap` dan `prefix_mode: PrefixMode` di `HostFilesystem`.
   - `HostFilesystem::new(prefix_root)` memakai `DriveMap::flat_legacy(prefix_root)` (zero perilaku berubah untuk M1/M2).
   - `HostFilesystem::new_with_drives(drive_map, prefix_mode)` mendukung `C:`..`Y:` penuh via `resolve_windows_path_with_drives`.
   - `initialize_thin_prefix(&self)` membuat hirarki `drive_c/windows/system32`, `drive_c/windows/Fonts`, `drive_c/users/player/AppData/{Local,LocalLow,Roaming}`, dan `dxvk_cache/` hanya bila `prefix_mode == PrefixMode::ThinPrefix`.
   - `sync_system_fonts(&self)` memanggil `sync_system_fonts_from_sources(&self, sources: &[&[u8]])` (default `/usr/share/fonts` + `$HOME/.local/share/fonts` bila ada) dengan kedalaman maksimum terbatas (maks 6 level), memakai `sys_lstat` untuk **tidak pernah mengikuti symlink direktori**, hanya men-symlink berkas reguler berekstensi `.ttf`/`.otf`/`.ttc` (case-insensitive) ke `Fonts/<basename>` bila target belum ada (`EEXIST` diabaikan aman).
   - Tambahkan `list_directory_entries(&self, windows_dir: &str)` untuk mendukung `FindFirstFile*`/`FindNextFile*` di Task 4.
4. `crates/linux-host/src/module_loader.rs` & `src/win64_api.rs`:
   - Pada `load_library_inner`: ekstrak `basename = extract_module_basename(name)` lalu normalisasi `.dll` sebelum memeriksa `self.builtins.find(normalized_basename)` sehingga path lengkap (`D:\...\vulkan-1.dll`) selalu memprioritaskan builtin `OverrideDisk`.
   - Jika tidak ditemukan di `self.filesystem.resolve_existing_path`, coba urutan fallback: `dll_directory` (dari `SetDllDirectoryW`), lalu `C:\windows\system32\<basename>` (bila mode `ThinPrefix`).
   - Pada `map_and_init_pe`: isi `full_path_utf16` menggunakan path Windows asli dari `DriveMap` (`C:\...` atau `D:\...`), bukan hardcode `"C:\\app.exe"`.
   - Pada `win64_get_proc_address`: jika alamat pointer `proc_name < 0x1_0000`, konversi ke `SymbolLookup::Ordinal(u16)` dan teruskan ke `module_loader.get_proc_address(...)`.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, Clippy 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add TracedStub, builtin-over-disk basename resolution, and dual-mode thin prefix"
```

---

### Task 3: `linux-host` — `ProcessSpawner` Trait, `CreateProcessW` + Jembatan NTSync, & Emulasi Parent Opt-In (`Toolhelp32` + `NtQuerySystemInformation`)

**Files:**
- Create: `crates/linux-host/src/process_manager.rs`
- Modify: `crates/linux-host/src/lib.rs`
- Modify: `crates/linux-host/src/win64_api.rs` (integrasi `ProcessManager`, `CompatOptions`, `WaitForSingleObject`/`WaitForMultipleObjects` pada `HandleEntry::ChildProcess`, `CloseHandle`, `GetExitCodeProcess`)
- Modify: `crates/linux-host/src/image_loader.rs` (tambahkan `process_spawner` & `compat_options` di `RunnerOptions`)

**Interfaces:**
- Consumes: Task 1 (`CompatOptions`, `ProcessObjectId`, `HandleEntry::ChildProcess`), Task 2 (`sys_fork`, `sys_execve`, `sys_wait4`), `LinuxNtSyncDevice`
- Produces:
  - `linux_host::process_manager::{ProcessSpawnRequest, SpawnedProcessInfo, ProcessSpawner, ProcessManager, SYNTHETIC_PARENT_PID, STILL_ACTIVE_EXIT_CODE}` (`SYNTHETIC_PARENT_PID: u32 = 4000`, `STILL_ACTIVE_EXIT_CODE: u32 = 259`)
  - Struct ABI fixed-width dengan `const` `size_of`/`offset_of!` asserts: `StartupInfoWLayout` (104B), `StartupInfoALayout` (104B), `ProcessInformationLayout` (24B), `ProcessEntry32WLayout` (568B), `ModuleEntry32WLayout` (1080B), `ThreadEntry32Layout` (28B), `SystemProcessInformationLayout` (256B), `UnicodeStringLayout` (16B)
  - `ProcessManager::build_process_snapshot(&self, current_pid: u32, current_exe_name: &str) -> SmallVec<[ProcessSnapshotItem; 4]>` (menyertakan PID `4000` + `<parent_name>` bila `CompatOptions::parent_process_name` aktif)
  - `ProcessManager::write_system_process_information(&self, ...)` untuk `ntdll.dll!NtQuerySystemInformation(5)`
  - `ProcessManager::spawn_child(&mut self, ntsync: &LinuxNtSyncDevice, req: &ProcessSpawnRequest<'_>) -> Result<(ProcessObjectId, u32), HostError>`

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk `ProcessManager`, parent emulation, dan child NTSync lifecycle**

Tambahkan test di `crates/linux-host/src/process_manager.rs`:
- `process_manager_snapshot_injects_parent_only_when_opt_in_enabled`: tanpa `parent_process_name`, snapshot hanya berisi proses saat ini (`th32ParentProcessID == 0` atau PID asli); dengan `parent_process_name = Some("steam.exe")`, snapshot menyertakan entri PID `4000` bernama `"steam.exe"` dan proses saat ini memiliki `th32ParentProcessID == 4000`, dan `write_system_process_information` menghasilkan 2 struct berantai (`NextEntryOffset` valid) dengan `InheritedFromUniqueProcessId == 4000`.
- `process_manager_child_ntsync_wait_exit_code_and_early_close_are_safe`: pakai fake `ProcessSpawner` yang men-signal event `/dev/ntsync` anak dengan exit code `42`, verifikasi `WaitForSingleObject` via `/dev/ntsync` langsung terbangun, `get_exit_code` mengembalikan `42` (setelah sebelumnya `259` `STILL_ACTIVE`), double-wait tetap berhasil, dan `close_child_handle` dini tidak membocorkan fd `/dev/ntsync` maupun panic.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host process_manager`
Expected: FAIL (`process_manager` belum ada).

- [ ] **Step 3: Implementasikan `process_manager.rs` & hubungkan ke `RuntimeState` / `win64_api.rs` / `image_loader.rs`**

1. `crates/linux-host/src/process_manager.rs`:
   - Definisikan seluruh struct ABI fixed-width (`#[repr(C)]` + `const` `size_of`/`offset_of!`).
   - Definisikan trait `ProcessSpawner: Send + Sync`:
     ```rust
     pub trait ProcessSpawner: Send + Sync {
         fn spawn_child(
             &self,
             request: &ProcessSpawnRequest<'_>,
             done_event_fd: FileDescriptor,
             exit_code_slot: &'static core::sync::atomic::AtomicI32,
         ) -> Result<SpawnedProcessInfo, HostError>;
     }
     ```
   - Implementasikan `LinuxFallbackProcessSpawner` (`#![no_std]` di `linux-host`): untuk child executable PE32+ memakai `/proc/self/exe` + `sys_fork`/`sys_execve` dengan monitor thread raw `clone()` (atau `wait4` non-blocking pada `poll_reap`) yang menyetel `exit_code_slot` dan men-signal `done_event_fd` lewat `NTSYNC_IOC_EVENT_SET`.
   - `ProcessManager` menyimpan `SmallVec<[ChildProcessRecord; 8]>` ber-ID `ProcessObjectId`, `CompatOptions`, serta fungsi `register_child`, `ntsync_event_for`, `get_exit_code`, `release_handle` (menutup fd event hanya setelah handle dilepas dan proses tidak lagi menulis ke slot).
   - Implementasikan builder snapshot `Toolhelp32` (`TH32CS_SNAPPROCESS` / `TH32CS_SNAPMODULE` / `TH32CS_SNAPTHREAD`) dan `SystemProcessInformation` (`5`).
2. `crates/linux-host/src/win64_api.rs` & `src/image_loader.rs`:
   - Tambahkan `process_manager: ProcessManager` pada `RuntimeState`.
   - Perbarui `resolve_waitable_ntsync` di `win64_api.rs` agar `HandleEntry::ChildProcess(id)` mengembalikan `NtSyncObjectId` milik `done_event` proses anak (sehingga `WaitForSingleObject` & `WaitForMultipleObjects` tetap 100% NTSync-only!).
   - Perbarui `win64_close_handle` agar `HandleEntry::ChildProcess(id)` memanggil `process_manager.release_handle(id, &ntsync)`.
   - Perbarui `RunnerOptions` di `image_loader.rs` dengan:
     - `pub process_spawner: Option<&'static dyn crate::process_manager::ProcessSpawner>`
     - `pub compat_options: CompatOptions`
     - `pub drive_map: Option<DriveMap>`
     - `pub main_exe_host_path: Option<&'a [u8]>` (untuk path Windows asli pada `GetModuleFileNameW` dan `GetCommandLineW`).

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add ProcessSpawner, CreateProcessW NTSync wait bridge, and opt-in parent emulation"
```

---

### Task 4: `linux-host` — Penuntasan `kernel32.dll` (+247 simbol Wave 3A) & `ntdll.dll` (+4 simbol)

**Files:**
- Create: `crates/linux-host/src/kernel32_wave3a.rs`
- Modify: `crates/linux-host/src/lib.rs`
- Modify: `crates/linux-host/src/win64_api.rs` (delegasikan simbol `kernel32.dll` Wave 3A ke `kernel32_wave3a::resolve_kernel32_wave3a_symbol`, dan perbarui `HandleEntry::{FindSearch, FileMapping}` di `CloseHandle` & `RuntimeState`)
- Modify: `crates/linux-host/src/dxvk_support_api.rs` (tambahkan 4 simbol `ntdll.dll`: `RtlInitUnicodeString`, `RtlPcToFileHeader`, `NtQueryInformationThread`, `NtQuerySystemInformation`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_three_a`, `FindSearchId`, `FileMappingId`), Task 2 (`traced_stub`, `HostFilesystem::list_directory_entries`, `DriveMap`), Task 3 (`ProcessManager`, `CreateProcessW`, `Toolhelp32`, `SystemProcessInformation`)
- Produces:
  - `linux_host::kernel32_wave3a::resolve_kernel32_wave3a_symbol(name: &str) -> Option<VirtualAddress>`
  - `linux_host::dxvk_support_api::resolve_ntdll_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>` (5 simbol: `RtlDllShutdownInProgress`, `RtlInitUnicodeString`, `RtlPcToFileHeader`, `NtQueryInformationThread`, `NtQuerySystemInformation`)

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk kelengkapan resolusi dan hot-path `kernel32` + `ntdll`**

Tambahkan test di `crates/linux-host/src/kernel32_wave3a.rs`:
- `kernel32_and_ntdll_resolve_every_wave_three_a_registry_symbol`: iterasi setiap entri `SymbolRegistry::wave_three_a()` untuk `kernel32.dll` dan `ntdll.dll`, pastikan `resolve_kernel32_symbol` / `resolve_ntdll_symbol` mengembalikan `Some(va)` non-nol untuk 100% simbol (menjamin tidak ada simbol yang tercecer dari daftar audit HSR).
- `kernel32_wave3a_slist_init_once_pointer_codec_and_find_file_succeed`: uji `InitializeSListHead`/`InterlockedPushEntrySList`/`InterlockedPopEntrySList`/`InterlockedFlushSList`, `InitOnceBeginInitialize`/`InitOnceComplete`, `EncodePointer`/`DecodePointer` roundtrip, `lstrlenW`/`lstrcpynW`/`lstrcmpiW`, `LCMapStringW`, `FindFirstFileExW`/`FindNextFileW`/`FindClose` pada direktori temporer, `CreateFileMappingW`/`MapViewOfFile`/`UnmapViewOfFile`, serta `ntdll!RtlInitUnicodeString` & `ntdll!NtQuerySystemInformation`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host kernel32_wave3a`
Expected: FAIL (`kernel32_wave3a` belum ada).

- [ ] **Step 3: Implementasikan `kernel32_wave3a.rs` dan 4 simbol tambahan `ntdll.dll`**

Implementasikan sesuai pembagian *tiered* di Spec §4 & §5:
1. **Hot-path fungsional penuh:**
   - **Startup/Env/CmdLine/Dirs:** `GetCommandLineA/W`, `GetStartupInfoA/W`, `GetEnvironmentStringsW`, `FreeEnvironmentStringsW`, `GetEnvironmentVariableA`, `SetEnvironmentVariableA/W`, `ExpandEnvironmentStringsA/W`, `GetComputerNameA/W`, `GetCurrentDirectoryA/W`, `SetCurrentDirectoryW`, `GetWindowsDirectoryA/W` (`C:\windows`), `GetSystemDirectoryW` (`C:\windows\system32`), `SetDllDirectoryW`.
   - **File/Find/Mapping/Drives/Pipes:** `FindFirstFileA/W`, `FindFirstFileExA/W`, `FindNextFileA/W`, `FindClose` (dengan wildcard `*`/`?` case-insensitive), `GetFileAttributesA/W`, `GetFileAttributesExA/W`, `SetFileAttributesW`, `GetFileSize`, `GetFileTime`, `SetFileTime`, `GetFileInformationByHandle`, `GetFileInformationByHandleEx`, `GetFinalPathNameByHandleA/W`, `GetFullPathNameW`, `GetLongPathNameW`, `SetFilePointer`, `SetEndOfFile`, `CopyFileW`, `MoveFileW`, `MoveFileExW`, `ReplaceFileW`, `CreateDirectoryA`, `RemoveDirectoryW`, `CreateFileMappingA/W`, `OpenFileMappingW`, `MapViewOfFile`, `UnmapViewOfFile`, `FlushViewOfFile` (berbasis `sys_mmap`/`sys_munmap` + `FileMappingId`), `GetLogicalDrives`, `GetLogicalDriveStringsA/W`, `GetDriveTypeW`, `GetVolumeInformationW`, `GetVolumePathNameW`, `GetDiskFreeSpaceExW`, `CreatePipe`, `PeekNamedPipe`.
   - **Sync/Threads/Process/Memory:** `InitializeCriticalSectionAndSpinCount`, `InitializeCriticalSectionEx`, `TryAcquireSRWLockExclusive`, `InitOnceBeginInitialize`, `InitOnceComplete`, `InitializeSListHead`, `InterlockedPushEntrySList`, `InterlockedPopEntrySList`, `InterlockedFlushSList`, `CreateEventExW`, `OpenEventA/W`, `CreateMutexA`, `CreateSemaphoreExW`, `WaitForMultipleObjectsEx`, `SleepEx`, `FreeLibraryAndExitThread`, `GetThreadPriority`, `SuspendThread`, `TerminateThread`, `TerminateProcess`, `GetProcessId`, `OpenProcess`, `OpenThread`, `GetExitCodeProcess`, `CreateProcessW`, `CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`, `Module32FirstW`, `Module32NextW`, `Thread32First`, `Thread32Next`, `GetProcessAffinityMask`, `GlobalAlloc/Free/Lock/Unlock`, `LocalAlloc`, `HeapCreate`, `HeapSize`, `HeapQueryInformation`, `GlobalMemoryStatus`, `GlobalMemoryStatusEx`, `GetLargePageMinimum`, `VirtualProtectEx`, `VirtualQueryEx`, `IsBadReadPtr`, `IsBadWritePtr`, `FlushInstructionCache`.
   - **Loader/SEH/Debug/Time/Locale/Strings/SysInfo/Resources/Threadpool:** `LoadLibraryExA/W`, `EncodePointer`, `DecodePointer`, `IsDebuggerPresent` (`0`), `IsProcessorFeaturePresent` (SSE/SSE2/CMPXCHG16B/XSAVE/RDTSCP true), `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, `RtlPcToFileHeader`, `RtlUnwind`, `RtlAddFunctionTable`, `RtlCaptureStackBackTrace`, `OutputDebugStringA/W`, `DebugBreak`, `GetTickCount`, `GetSystemTime`, `GetLocalTime`, `GetSystemTimes`, `FileTimeToSystemTime`, `FileTimeToLocalFileTime`, `SystemTimeToFileTime`, `SystemTimeToTzSpecificLocalTime`, `CompareFileTime`, `GetDynamicTimeZoneInformation`, `GetNativeSystemInfo`, `GetLogicalProcessorInformation`, `GetLogicalProcessorInformationEx`, `GetVersionExA/W` (Windows 10 `10.0.19045`), `VerSetConditionMask`, `VerifyVersionInfoA/W`, `GetACP`/`GetOEMCP` (`65001`/`1252`), `GetCPInfo`, `IsValidCodePage`, `IsValidLocale`, `GetUserDefaultLCID` (`0x0409`), `GetUserDefaultLocaleName` (`"en-US"`), `GetThreadLocale`, `CompareStringW/Ex`, `LCMapStringW/Ex`, `GetStringTypeW`, `GetLocaleInfoW/Ex`, `GetDateFormatW`, `GetTimeFormatW`, `EnumSystemLocalesW`, `lstrlenW`, `lstrcpyW`, `lstrcpynW`, `lstrcatW`, `lstrcmpA`, `lstrcmpiW`, `FormatMessageW`, `GetErrorMode`, `SetErrorMode`, `SetStdHandle`, `GetConsoleMode`, `SetConsoleMode`, `GetConsoleCP`, `GetConsoleOutputCP`, `GetConsoleScreenBufferInfo`, `WriteConsoleA`, `ReadConsoleA/W`, `SetConsoleCtrlHandler`, `SetHandleInformation`, `K32EnumProcessModules/Ex`, `K32GetModuleFileNameExA/W`, `K32GetModuleInformation`, `K32GetMappedFileNameW`, `K32GetProcessImageFileNameW`, `FindResourceW`, `LoadResource`, `LockResource`, `SizeofResource`, `EnumResourceNamesW`, serta minimal `CreateThreadpool*`/`SubmitThreadpoolWork`/`CloseThreadpool*`.
2. **Stub terinstrumentasi (`define_traced_stub!`)** untuk sisa simbol dingin `kernel32` (Fibers `CreateFiber`/`ConvertThreadToFiber`/`ConvertFiberToThread`/`DeleteFiber`/`SwitchToFiber`, `EnumSystemFirmwareTables`/`GetSystemFirmwareTable`, `GetSystemPowerStatus`, `CancelIo`, `GetOverlappedResult`, `QueueUserAPC`, `RegisterWaitForSingleObject`, `CreateWaitableTimerA`/`SetWaitableTimer`, `OpenFileById`, `QueryDosDeviceW`, `QueryFullProcessImageNameW` → atau implementasikan tipis via `GetModuleFileNameW`, `AttachConsole`, `FlushConsoleInputBuffer`, `ReadConsoleInputA/W`, `SetConsoleTextAttribute`, `SetThreadContext`, `GetThreadContext`, `ReadProcessMemory`, `SetThreadStackGuarantee`, `K32QueryWorkingSet`, `AreFileApisANSI`, `Wow64DisableWow64FsRedirection`/`Wow64EnableWow64FsRedirection`).
3. **`ntdll.dll` (+4)** di `dxvk_support_api.rs`: `RtlInitUnicodeString`, `RtlPcToFileHeader`, `NtQueryInformationThread`, `NtQuerySystemInformation` (delegasi `SystemProcessInformation = 5` ke `ProcessManager`).

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): implement Wave 3A kernel32 (247 symbols) and ntdll (4 symbols)"
```

---

### Task 5: `linux-host` — Modul Builtin OS Wave 3A (`advapi32`, `shell32`, `shlwapi`, `bcrypt`, `version`, `setupapi`, `normaliz`, + Stub Dingin Terinstrumentasi)

**Files:**
- Create: `crates/linux-host/src/os_builtins_wave3a.rs`
- Modify: `crates/linux-host/src/lib.rs`
- Modify: `crates/linux-host/src/dxvk_support_api.rs` (delegasikan perluasan `advapi32` +51, `version` +3, `setupapi` +6 ke `os_builtins_wave3a`)
- Modify: `crates/linux-host/src/image_loader.rs` (daftarkan modul builtin baru: `shell32`, `shlwapi`, `bcrypt`, `normaliz`, `wldap32`, `dbghelp`, `powrprof`, `wlanapi`, `iphlpapi`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_three_a`), Task 2 (`traced_stub`, `sys_getrandom`, `HostFilesystem`), `dxvk_support_api`
- Produces:
  - Handle sintetis `0xFFFF_0000_0000_000D..0016` sesuai peta Spec §4.2:
    - `BUILTIN_SHELL32_HANDLE` (`0x000D`), `BUILTIN_SHLWAPI_HANDLE` (`0x000E`), `BUILTIN_BCRYPT_HANDLE` (`0x000F`), `BUILTIN_IPHLPAPI_HANDLE` (`0x0011`), `BUILTIN_WLDAP32_HANDLE` (`0x0012`), `BUILTIN_DBGHELP_HANDLE` (`0x0013`), `BUILTIN_POWRPROF_HANDLE` (`0x0014`), `BUILTIN_NORMALIZ_HANDLE` (`0x0015`), `BUILTIN_WLANAPI_HANDLE` (`0x0016`)
  - Resolver `resolve_shell32_symbol`, `resolve_shlwapi_symbol`, `resolve_bcrypt_symbol`, `resolve_normaliz_symbol`, `resolve_wldap32_symbol` (16 ordinal via `SymbolLookup::Ordinal`), `resolve_dbghelp_symbol`, `resolve_powrprof_symbol`, `resolve_wlanapi_symbol`, `resolve_iphlpapi_symbol`, serta ekstensi `resolve_advapi32_wave3a_symbol`, `resolve_version_wave3a_symbol`, `resolve_setupapi_wave3a_symbol`.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk seluruh modul builtin OS Wave 3A**

Tambahkan test di `crates/linux-host/src/os_builtins_wave3a.rs`:
- `os_builtins_wave3a_resolve_all_registered_names_and_wldap32_ordinals`: iterasi seluruh entri `SymbolRegistry::wave_three_a()` untuk `advapi32`, `shell32`, `shlwapi`, `bcrypt`, `version`, `setupapi`, `normaliz`, `dbghelp`, `powrprof`, `wlanapi`, `iphlpapi` (by name) dan `wldap32` (16 ordinal `#14..#301` by `SymbolLookup::Ordinal`), pastikan 100% mengembalikan `Some(va)`.
- `os_builtins_wave3a_registry_bcrypt_shell32_and_shlwapi_behave_correctly`:
  - `advapi32`: `RegCreateKeyExW` → `RegSetValueExW` → `RegQueryValueExW` → `RegGetValueW` → `RegDeleteValueA` → `RegCloseKey`, plus `CryptGenRandom` menghasilkan byte acak non-konstan.
  - `bcrypt`: `BCryptGenRandom` mengisi buffer 32 byte dengan entropy Linux `getrandom`.
  - `shell32`: `SHGetKnownFolderPath(FOLDERID_LocalAppDataLow)` mengembalikan `C:\users\player\AppData\LocalLow`, `SHGetFolderPathW(CSIDL_APPDATA)` mengembalikan `C:\users\player\AppData\Roaming`, `CommandLineToArgvW` memecah argumen ber-kutip dengan benar.
  - `shlwapi`: `PathCombineW`, `PathAppendW`, `PathFindFileNameW`, `PathRemoveFileSpecW`, `StrStrIW` lulus happy path & boundary.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host os_builtins_wave3a`
Expected: FAIL (`os_builtins_wave3a` belum ada).

- [ ] **Step 3: Implementasikan `os_builtins_wave3a.rs` dan registrasi di `dxvk_support_api.rs` + `image_loader.rs`**

1. **`advapi32.dll` (+51):**
   - In-memory registry store (`FutexLock<RegistryStore>`): key hierarkis case-insensitive mendukung `HKEY_CURRENT_USER`, `HKEY_LOCAL_MACHINE`, `HKEY_CLASSES_ROOT`, `RegCreateKeyW/ExW`, `RegOpenKeyExA/W`, `RegSetValueExA/W`, `RegQueryValueExA/W`, `RegGetValueW`, `RegDeleteValueA`, `RegEnumKeyA/ExW`, `RegEnumValueW`, `RegQueryInfoKeyA/W`, `RegCloseKey`.
   - `CryptGenRandom` via `sys_getrandom`; `GetUserNameA/W` → `"player"`.
   - `define_traced_stub!` untuk SCM (`OpenSCManagerW`, `OpenServiceW`, `CreateServiceW`, `StartServiceW`, `ControlService`, `ChangeServiceConfigW`, `DeleteService`, `CloseServiceHandle`, `QueryServiceStatus`, `QueryServiceStatusEx`, `EnumServicesStatusExW`), CryptoAPI legacy (`CryptAcquireContext*`, `CryptCreateHash`, `CryptHashData`, `CryptGetHashParam`, `CryptDeriveKey`, `CryptEncrypt`, `CryptDecrypt`, `CryptSetKeyParam`, `CryptDestroyKey/Hash`, `CryptReleaseContext`), Token/SID/EventLog (`OpenProcessToken`, `OpenThreadToken`, `GetTokenInformation`, `AdjustTokenPrivileges`, `LookupPrivilegeValueW`, `LookupAccountNameW`, `LookupAccountSidW`, `ConvertSidToStringSidW`, `GetSidSubAuthority`, `RegisterEventSourceW`, `ReportEventW`, `DeregisterEventSource`, `GetCurrentHwProfileA`).
2. **`bcrypt.dll` (1):** `BCryptGenRandom` via `sys_getrandom`.
3. **`shell32.dll` (6):** Implementasi nyata `CommandLineToArgvW`, `SHGetFolderPathA/W`, `SHGetKnownFolderPath` (alokasi via `win64_heap_alloc` agar cocok dengan `CoTaskMemFree`/`LocalFree`), serta `define_traced_stub!` untuk `SHFileOperationW`, `ShellExecuteW`.
4. **`shlwapi.dll` (18):** Implementasi nyata semua fungsi path & string (`PathAppendA/W`, `PathCombineA/W`, `PathCanonicalizeW`, `PathFileExistsA`, `PathFindFileNameA/W`, `PathIsDirectoryW`, `PathIsSameRootA`, `PathRemoveFileSpecW`, `PathStripPathW`, `StrStrIA`, `StrStrIW`, `StrRStrIW`) + `SHGetValueW`/`SHDeleteKeyW`/`SHEnumKeyExW` mengarah ke `RegistryStore`.
5. **`version.dll` (+3) & `setupapi.dll` (+6):** Varian wide/ANSI konsisten dengan `dxvk_support_api.rs` (`SetupDiDestroyDeviceInfoList` mengembalikan `1`, sisanya error bersih/traced).
6. **`normaliz.dll` (2):** `IdnToAscii`, `IdnToUnicode`.
7. **Modul stub dingin terinstrumentasi (`define_traced_stub!`):** `wldap32.dll` (16 ordinal via `SymbolLookup::Ordinal`), `dbghelp.dll` (`MiniDumpWriteDump`), `powrprof.dll` (`CallNtPowerInformation`), `wlanapi.dll` (6), `iphlpapi.dll` (14).
8. Daftarkan seluruh 9 modul builtin baru ke `image_loader.rs::load_and_run_executable_with_options`.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 5**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add Wave 3A OS builtins (advapi32, shell32, shlwapi, bcrypt, normaliz, traced stubs)"
```

---

### Task 6: Runner CLI/Env Generik, `PosixProcessSpawner`, Fixture PE64 Wave 3A, & Verifikasi Akhir Wave 3A (`StarRail.exe` `0 missing` OS)

**Files:**
- Modify: `crates/executable-runner/src/cli.rs`
- Modify: `crates/executable-runner/src/main.rs`
- Modify: `crates/wayland-runner/src/ffi.rs`
- Modify: `crates/wayland-runner/src/posix_spawner.rs`
- Modify: `crates/wayland-runner/src/main.rs`
- Create: `fixtures/windows-m3/wave3a_child_helper.c`
- Create: `fixtures/windows-m3/wave3a_prefix_process_test.c`
- Modify: `crates/executable-runner/tests/end_to_end.rs`
- Create: `docs/superpowers/reports/2026-12-29-milestone3-wave3a-report.md`

**Interfaces:**
- Consumes: Task 1–5 (`DriveMap`, `CompatOptions`, `ProcessSpawner`, `SymbolRegistry::wave_three_a`, `RunnerOptions`)
- Produces:
  - CLI identik di `win64-runner` dan `win64-wayland-runner`:
    `run [--prefix=<dir> | --prefix <dir>] [--drive=<L>=<path>]... [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--trace-symbols | --trace-module=<csv>] <exe>`
  - Env opt-in di `wayland-runner`: `WIN64_PREFIX`, `WIN64_PARENT_PROCESS`, `BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`, serta auto-export `DXVK_STATE_CACHE_PATH=<prefix>/dxvk_cache` bila belum disetel pada mode `ThinPrefix`.
  - `wayland_runner::posix_spawner::POSIX_PROCESS_SPAWNER: PosixProcessSpawner` (memakai `posix_spawn` ke `/proc/self/exe` + monitor thread `waitpid` yang men-signal `NTSYNC_IOC_EVENT_SET` pada fd event anak).

- [ ] **Step 1: Tulis unit test CLI & `PosixProcessSpawner` yang gagal terlebih dahulu**

1. Di `crates/executable-runner/src/cli.rs`:
   - `cli_parse_args_accepts_wave3a_prefix_drive_and_compat_flags_and_rejects_drive_z`: uji `--prefix=/tmp/pfx`, `--drive=D=/mnt/game`, `--emulate-parent-process=steam.exe`, `--block-first-net-req`, `--stub-wintrust`, serta penolakan `--drive=Z=/`.
2. Di `crates/wayland-runner/src/posix_spawner.rs`:
   - `posix_process_spawner_runs_child_signals_ntsync_and_reports_exit_code`: spawn child native ringan (`/bin/sh -c "exit 7"` atau helper test) via `PosixProcessSpawner`, tunggu event `/dev/ntsync`, verifikasi exit code `7`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p executable-runner --bin win64-runner; cargo test -p wayland-runner posix_process_spawner`
Expected: FAIL (flag & `PosixProcessSpawner` belum ada).

- [ ] **Step 3: Implementasikan CLI/env generik di kedua runner dan `PosixProcessSpawner` di `wayland-runner`**

1. `crates/executable-runner/src/cli.rs` & `src/main.rs`:
   - Dukung seluruh flag Wave 3A (`--prefix=<dir>` & `--prefix <dir>`, `--drive=<L>=<path>`, `--emulate-parent-process=<name>`, `--block-first-net-req`, `--stub-wintrust`).
   - Saat `--prefix` diberikan: bangun `DriveMap::thin_prefix` + otomatis petakan `D:` ke direktori induk executable (bila berada di luar `drive_c/` dan `D:` belum dipetakan eksplisit) + panggil `initialize_thin_prefix` & `sync_system_fonts`. Saat `--prefix` tidak diberikan: pertahankan `FlatLegacy` (nol efek samping).
   - Perbarui `inspect` memakai `SymbolRegistry::wave_three_a()`.
2. `crates/wayland-runner/src/ffi.rs`, `src/posix_spawner.rs`, & `src/main.rs`:
   - Tambahkan binding `posix_spawn` / `waitpid` di `ffi.rs` dan implementasikan `PosixProcessSpawner` (meneruskan flag `--prefix`, `--drive`, `--emulate-parent-process`, `--block-first-net-req`, `--stub-wintrust` ke `/proc/self/exe` untuk target `.exe`, lalu thread monitor memanggil `waitpid` dan men-signal fd `/dev/ntsync` anak dengan `ioctl(NTSYNC_IOC_EVENT_SET)`).
   - Perbarui `run_cli()` di `wayland-runner/src/main.rs` membaca CLI flags + fallback env (`WIN64_PREFIX`, `WIN64_PARENT_PROCESS`, `BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`), mengatur `DXVK_STATE_CACHE_PATH` otomatis pada mode `ThinPrefix` bila belum ada, dan mengoper `POSIX_PROCESS_SPAWNER` ke `RunnerOptions`.
   - Perbarui `inspect` memakai `SymbolRegistry::wave_three_a()`.

- [ ] **Step 4: Bangun fixture PE64 freestanding Wave 3A dan tambahkan test E2E di `executable-runner` & `wayland-runner`**

Buat 2 fixture C freestanding (`clang --target=x86_64-pc-windows-msvc -ffreestanding -O2` + `lld-link /nodefaultlib /subsystem:console /entry:mainCRTStartup`):
1. `fixtures/windows-m3/wave3a_child_helper.c` → keluar langsung dengan `ExitProcess(42)`.
2. `fixtures/windows-m3/wave3a_prefix_process_test.c` → memverifikasi:
   - `GetModuleFileNameW(NULL)` mengembalikan path `D:\wave3a_prefix_process_test.exe` (bukan `"C:\\app.exe"`), `GetLogicalDrives()` memiliki bit `C` & `D` dan bit `Z` nol.
   - `SHGetKnownFolderPath(FOLDERID_LocalAppDataLow)` mengembalikan `C:\users\player\AppData\LocalLow`.
   - `FindFirstFileExW(L"C:\\windows\\Fonts\\*")` berjalan bersih dan membaca berkas dari `D:\`.
   - `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` + `Process32FirstW`/`Process32NextW` + `ntdll!NtQuerySystemInformation(5)` menemukan parent `steam.exe` (PID 4000) saat `--emulate-parent-process=steam.exe` diberikan.
   - `LoadLibraryW(L"D:\\sub\\vulkan-1.dll")` (ketika file decoy ada di `D:\sub\vulkan-1.dll` pada `win64-wayland-runner`) mengembalikan handle builtin `vulkan-1.dll`.
   - `RegCreateKeyExW`/`RegSetValueExW`/`RegQueryValueExW`, `BCryptGenRandom`, `CreateFileMappingW`/`MapViewOfFile`, serta `CreateProcessW(L"D:\\wave3a_child_helper.exe")` + `WaitForSingleObject` (`/dev/ntsync`) + `GetExitCodeProcess == 42`.
   - Pemanggilan satu simbol dingin (`wldap32.dll!#14` via `LoadLibraryA` + `GetProcAddress` ordinal 14) mencetak `[STUB] wldap32.dll!#14` tepat sekali di stderr.

Tambahkan integration test E2E untuk fixture tersebut (menjalankan baik lewat `win64-runner` maupun `win64-wayland-runner` dengan mode flat vs thin-prefix dan dengan vs tanpa `--emulate-parent-process=steam.exe`).

- [ ] **Step 5: Verifikasi lengkap seluruh gerbang mutu Wave 3A & audit read-only HSR**

Run:
```bash
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo build --release --workspace && \
./target/release/win64-wayland-runner inspect /mnt/SSD_Data/GAME/HSR/StarRail.exe && \
./target/release/win64-wayland-runner inspect /mnt/SSD_Data/GAME/HSR/GameAssembly.dll | grep -c "wldap32.dll" || true
```
Pastikan pula:
- `StarRail.exe`: seluruh 29 simbol `KERNEL32.dll` berstatus `[READY]` (`0 missing` untuk DLL OS; satu-satunya `[MISSING]` adalah `UnityPlayer.dll!UnityMain` yang berasal dari DLL game di disk).
- `GameAssembly.dll` & `mhypbase.dll`: seluruh 16 ordinal `wldap32.dll` dan 4 simbol `ntdll.dll` berstatus `[READY]`.
- Audit statis `AGENTS.md`: 0 `#[allow]`, 0 `.unwrap()`/`.expect()`, 0 `dolphin`/`shadow` di luar header baris 1, 0 `libc`/`std` di 4 crate inti, `readelf -d target/release/win64-runner` tetap statis murni, 0 biner game/DXVK di `git status`.
- Simpan laporan hasil verifikasi ke `docs/superpowers/reports/2026-12-29-milestone3-wave3a-report.md`.

- [ ] **Step 6: Commit Task 6**

```bash
git add crates/executable-runner/ crates/wayland-runner/ fixtures/windows-m3/ docs/superpowers/reports/2026-12-29-milestone3-wave3a-report.md
git commit -m "feat(m3-wave3a): wire CLI/env compat flags, PosixProcessSpawner, Wave 3A fixture, and verify StarRail.exe OS symbols"
```
