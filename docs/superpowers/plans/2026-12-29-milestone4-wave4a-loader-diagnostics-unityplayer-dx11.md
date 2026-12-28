<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Milestone 4 Wave 4A — Diagnostik Loader, Forwarding API-Set/`kernelbase`, PE Jumbo `.pdata`, & Tembus Boot `UnityPlayer.dll` → DX11 Wayland Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menambahkan diagnostik kegagalan loader (`--trace-loader`), forwarding `kernelbase.dll`/`api-ms-win-*`/`ext-ms-win-*`, `advapi32.dll!SystemFunction036`, optimasi zero-copy `.pdata` untuk PE jumbo (`GameAssembly.dll` 563 MB), dan menembus blocker live `unityplayer.dll+0x1ada129` agar `StarRail.exe` melaju ke `UnityMain` → jendela Wayland + DXVK DX11 sambil merekam jejak empiris SCM/`DeviceIoControl` `mhypbase.dll` untuk Wave 4B.

**Architecture:** Forwarding nama DLL sistem dan enum `LoaderTraceMode` ditempatkan di `windows-runtime` (`#![no_std]`, Miri-verified), validasi `.pdata` tanpa alokasi heap di `portable-executable` (`#![no_std]`, Miri-verified), sedangkan logging `[LOAD-MISS]`/`[PROC-MISS]`, `SystemFunction036`, dan pencarian biner `.pdata` langsung di image terpetakan ditempatkan di `linux-host` (`#![no_std]`, nol `libc`). Kedua runner (`win64-runner` & `win64-wayland-runner`) menerima flag generik `--trace-loader`.

**Tech Stack:** Rust 2024 (`#![no_std]` 4 crate inti + `std`/`dlopen` khusus `wayland-runner`), DXVK v3.2.1 (`/home/budicuy/Faugus/stella-sora/drive_c/windows/system32/{dxgi.dll,d3d11.dll}`), clang/lld-link freestanding PE64 fixtures, Miri nightly, Clippy `-D warnings`.

**Spec:** [2026-12-29-milestone4-starrail-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone4-starrail-playable-design.md)

## Global Constraints

- **Isolasi repo:** Dilarang memodifikasi atau menyalin kode dari `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`. Jangan pernah meng-commit biner berhak cipta (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`, `dxgi.dll`, `d3d11.dll`).
- **Penamaan & copyright:** Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, biner, `Cargo.toml`, komentar, atau output CLI (kecuali nama folder root dan baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` pada setiap berkas `.rs`).
- **Kualitas & keamanan Rust:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`/`.expect()` di 4 crate inti, `dead_code = "deny"`, komentar bergaya Linux kernel-doc pada API publik dan `// SAFETY:` di atas setiap blok `unsafe`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]`, struct ABI `#[repr(C)]` fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`) + compile-time asserts, enum pengganti multi-`bool` (`LoaderTraceMode`), `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance (`addr()`/`with_exposed_provenance`), inline-first `[T; N]` / `SmallVec`.
- **Kemurnian 4 crate inti:** `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner` wajib tetap `#![no_std]`, bebas `std`/`libc`/grafis, Miri-verified (`portable-executable` + `windows-runtime`), **NTSync-only**, dan **Wayland-only**.
- **Nol hardcode game:** Dilarang melakukan percabangan berdasarkan `"StarRail.exe"` atau nama game apa pun; seluruh perilaku opt-in dan diagnostik bersifat generik.

## Review Focus

1. **ABI 2-argumen `advapi32.dll!SystemFunction036` (`RtlGenRandom`):** Signature Windows adalah `BOOLEAN SystemFunction036(PVOID buf, ULONG len)` (2 parameter, mengembalikan `u8` `1`/`0`), BUKAN 3 parameter seperti `CryptGenRandom`; pointer null harus mengembalikan `0` dan `len == 0` harus aman mengembalikan `1` tanpa dereference — diuji di Task 2.
2. **Forwarding API-set & `kernelbase.dll` tanpa memecah nama DLL lain:** `canonicalize_library_name` wajib memetakan `kernelbase.dll` & `api-ms-win-core-*` → `kernel32.dll`, `api-ms-win-security-*` → `advapi32.dll`, dan `ext-ms-win-ntuser-*` → `user32.dll` baik saat `inspect`, `LoadLibraryA/W`, maupun `GetModuleHandleA/W`, tanpa salah meneruskan DLL biasa (`kernel_custom.dll`, `user32_extra.dll`) — diuji di Task 1 & Task 2.
3. **`.pdata` zero-copy pada PE jumbo (`GameAssembly.dll` 563 MB, 1,78 juta entri) & validasi proteksi baca:** Lookup `.pdata` langsung di memori terpetakan tidak boleh menggandakan alokasi heap puluhan MB, wajib tetap menolak `.pdata` yang tidak berada dalam section berizin `IMAGE_SCN_MEM_READ` atau ukuran bukan kelipatan 12 byte, dan aman bila `.pdata` tidak ada — diuji di Task 1 & Task 2.
4. **Keamanan pointer & noise `--trace-loader`:** `[PROC-MISS]` wajib membedakan pencarian nama ANSI vs ordinal (`addr <= 0xFFFF`) tanpa pernah mendereference integer ordinal sebagai pointer C-string, dan tetap diam (`0` baris `[LOAD-MISS]`/`[PROC-MISS]`) ketika `--trace-loader` maupun `--trace-symbols` tidak diaktifkan — diuji di Task 2 & Task 3.
5. **Batas jujur & kebersihan uji live `StarRail.exe`:** Uji live menggunakan batas waktu bertahap (15 detik → 60 detik), membersihkan `/tmp/hsr_m4_prefix` & memeriksa tidak ada proses zombie, dan mencatat status aktual secara faktual di laporan Wave 4A beserta jejak SCM/`DeviceIoControl` `mhypbase.dll` — diverifikasi di Task 4.

---

### Task 1: `portable-executable` & `windows-runtime` — Validasi `.pdata` Zero-Alloc, Forwarding API-Set/`kernelbase`, `LoaderTraceMode`, & `SymbolRegistry::wave_four_a()`

**Files:**
- Modify: `crates/portable-executable/src/exception.rs` (tambah `validate_exception_directory_bounds(&self) -> Result<Option<(RelativeVirtualAddress, usize)>, PortableExecutableError>`)
- Modify: `crates/windows-runtime/src/trace_filter.rs` (tambah `LoaderTraceMode { Disabled, MissesOnly }`)
- Create: `crates/windows-runtime/src/wave4a_symbols.rs` (entri tambahan Wave 4A: `advapi32.dll!SystemFunction036`, `user32.dll!PeekMessageW`)
- Modify: `crates/windows-runtime/src/symbol_registry.rs` (perluas `canonicalize_library_name`, tambah `SymbolId::WaveFourA(u16)`, `WAVE_FOUR_A_SYMBOLS`, `SymbolRegistry::wave_four_a()`)
- Modify: `crates/windows-runtime/src/lib.rs` (re-export `LoaderTraceMode`, `wave4a_symbols`, `WAVE_FOUR_A_SYMBOLS`)

**Interfaces:**
- Consumes: `PortableExecutable`, `SymbolEntry`, `OrdinalSymbolEntry`, `SymbolRegistry::wave_three_c()`
- Produces:
  - `portable_executable::PortableExecutable::validate_exception_directory_bounds(&self) -> Result<Option<(RelativeVirtualAddress, usize)>, PortableExecutableError>`
  - `windows_runtime::trace_filter::LoaderTraceMode { Disabled, MissesOnly }` (`Default` = `Disabled`)
  - `windows_runtime::symbol_registry::SymbolRegistry::canonicalize_library_name(&str) -> &str` (memetakan `kernelbase.dll` & `api-ms-win-core-*` → `kernel32.dll`, `api-ms-win-security-*` → `advapi32.dll`, `ext-ms-win-ntuser-*` → `user32.dll`)
  - `windows_runtime::symbol_registry::SymbolRegistry::wave_four_a() -> SymbolRegistry` (seluruh Wave 3C + `advapi32.dll!SystemFunction036` + `user32.dll!PeekMessageW`)

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/portable-executable/src/exception.rs`:
  - `validate_exception_directory_bounds_accepts_valid_missing_and_rejects_unaligned_or_oob`: verifikasi return `Ok(Some((rva, count)))` untuk `.pdata` valid, `Ok(None)` bila tidak ada, dan `Err(InvalidExceptionDirectory)` untuk ukuran bukan kelipatan 12 atau melewati raw section.
- `crates/windows-runtime/src/symbol_registry.rs`:
  - `symbol_registry_wave_four_a_forwards_kernelbase_security_ntuser_and_resolves_extras`: pastikan `canonicalize_library_name("kernelbase.dll") == "kernel32.dll"`, `canonicalize_library_name("api-ms-win-core-fibers-l1-1-1.dll") == "kernel32.dll"`, `canonicalize_library_name("api-ms-win-security-base-l1-1-0.dll") == "advapi32.dll"`, `canonicalize_library_name("ext-ms-win-ntuser-dialogbox-l1-1-0.dll") == "user32.dll"`, serta nama tidak cocok (`"kernel_custom.dll"`, `"user32_extra.dll"`) tidak diubah; pastikan `wave_four_a()` meresolusi `advapi32.dll!SystemFunction036` dan `user32.dll!PeekMessageW` tanpa duplikat (Review Focus #2).
- `crates/windows-runtime/src/trace_filter.rs`:
  - `loader_trace_mode_defaults_to_disabled_and_distinguishes_misses_only`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p portable-executable -p windows-runtime -- validate_exception_directory_bounds symbol_registry_wave_four_a loader_trace_mode`
Expected: FAIL (method, enum, dan simbol belum ada).

- [ ] **Step 3: Implementasikan `validate_exception_directory_bounds`, `LoaderTraceMode`, perluasan `canonicalize_library_name`, dan `wave4a_symbols.rs` + `wave_four_a()`**

Gunakan `validate_exception_directory_bounds` juga dari dalam `parse_exception_directory` (DRY, nol duplikasi logika batas section). Pastikan tabel besar memakai `pub static`.

- [ ] **Step 4: Jalankan test, Miri, dan Clippy pada kedua crate inti**

Run:
```bash
cargo test -p portable-executable -p windows-runtime && \
cargo +nightly miri test -p portable-executable -p windows-runtime -- exception symbol_registry trace_filter && \
cargo clippy -p portable-executable -p windows-runtime --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/portable-executable/ crates/windows-runtime/
git commit -m "feat(core): add zero-alloc pdata validation, API-set/kernelbase forwarding, and LoaderTraceMode"
```

---

### Task 2: `linux-host` — `SystemFunction036`, Forwarding Loader, Zero-Copy `.pdata`, & Diagnostik `[LOAD-MISS]`/`[PROC-MISS]`

**Files:**
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (tambah `advapi32_system_function_036` + route di `resolve_advapi32_wave3a_symbol`)
- Modify: `crates/linux-host/src/module_loader.rs` (gunakan `SymbolRegistry::canonicalize_library_name` di `load_library_inner` & `get_module_handle_by_name`; ganti double-alloc `.pdata` dengan validasi `validate_exception_directory_bounds` + binary search langsung ke memori `.pdata` terpetakan; tambah `module_name_for_handle(ModuleHandle) -> Option<&str>`)
- Modify: `crates/linux-host/src/win64_api.rs` (tambah `loader_trace` atomic/state, cetak `[LOAD-MISS]` di `load_library_by_str` dan `[PROC-MISS]` di `win64_get_proc_address` dengan aman untuk nama maupun ordinal)
- Modify: `crates/linux-host/src/image_loader.rs` (tambah `loader_trace: LoaderTraceMode` pada `RunnerOptions` dan instal saat startup)
- Modify: `crates/linux-host/src/lib.rs` (re-export `LoaderTraceMode`)

**Interfaces:**
- Consumes: Task 1 (`validate_exception_directory_bounds`, `LoaderTraceMode`, `SymbolRegistry::canonicalize_library_name`, `SymbolRegistry::wave_four_a()`)
- Produces:
  - `advapi32.dll!SystemFunction036(buf: *mut u8, len: u32) -> u8` (2 argumen ABI Win64, `sys_getrandom`)
  - `linux_host::image_loader::RunnerOptions::loader_trace: LoaderTraceMode`
  - `linux_host::module_loader::ModuleLoader::module_name_for_handle(&self, handle: ModuleHandle) -> Option<&str>`
  - Output stderr deterministik ketika `LoaderTraceMode::MissesOnly` aktif:
    - `[LOAD-MISS] LoadLibrary("<name>")`
    - `[PROC-MISS] GetProcAddress(<mod>, "<name>")` atau `[PROC-MISS] GetProcAddress(<mod>, #<ord>)`

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `os_builtins_wave3a.rs`:
  - `advapi32_system_function_036_fills_random_bytes_and_handles_null_or_zero`: verifikasi `resolve_advapi32_symbol("SystemFunction036")` non-nol, `SystemFunction036(null, 16) == 0`, `SystemFunction036(null, 0) == 1`, dan 2 panggilan 32-byte menghasilkan buffer berbeda dengan return `1` (Review Focus #1).
- `module_loader.rs`:
  - `module_loader_forwards_kernelbase_and_api_set_to_canonical_builtins`: verifikasi `load_library("kernelbase.dll")`, `load_library("api-ms-win-core-fibers-l1-1-1.dll")`, `load_library("ext-ms-win-ntuser-dialogbox-l1-1-0.dll")`, dan `get_module_handle_by_name("kernelbase.dll")` mengembalikan handle builtin kanonis masing-masing (Review Focus #2).
  - `module_loader_lookup_runtime_function_uses_mapped_pdata_without_heap_copy`: verifikasi `lookup_runtime_function_ptr` menemukan `RuntimeFunction` pada image PE valid dan tetap menolak `.pdata` non-readable (Review Focus #3).
- `win64_api.rs`:
  - `win64_api_format_loader_miss_handles_name_and_ordinal_safely`: verifikasi helper pemformat `[LOAD-MISS]` dan `[PROC-MISS]` untuk `SymbolLookup::Name("MissingFn")` dan `SymbolLookup::Ordinal(42)` tanpa dereference pointer ordinal, serta tidak aktif saat `LoaderTraceMode::Disabled` (Review Focus #4).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- advapi32_system_function_036 module_loader_forwards_kernelbase module_loader_lookup_runtime_function_uses_mapped_pdata win64_api_format_loader_miss`
Expected: FAIL.

- [ ] **Step 3: Implementasikan perubahan pada `os_builtins_wave3a.rs`, `module_loader.rs`, `win64_api.rs`, `image_loader.rs`, dan `lib.rs`**

- Pada `module_loader.rs`: hapus field `pdata_functions: Vec<(RuntimeFunction, u32)>` yang menggandakan `.pdata` di heap; simpan hanya `pdata_dir: Option<(RelativeVirtualAddress, usize)>` (divalidasi lewat `validate_exception_directory_bounds` + cek `readable_spans`), lalu lakukan binary search `O(log N)` langsung pada slice `RuntimeFunction` (12-byte `#[repr(C)]`) di dalam image terpetakan saat `lookup_runtime_function_ptr` dipanggil!
  - Pastikan pointer hasil alignment 4-byte (`read_unaligned` saat membandingkan key binary search) agar bebas UB bila `pdata_rva` tidak 4-byte aligned, dan pastikan hanya mengembalikan pointer saat `rva >= begin && rva < end` dan seluruh `.pdata` berada dalam `readable_spans`.

- [ ] **Step 4: Verifikasi seluruh unit test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add SystemFunction036, API-set forwarding, zero-copy pdata, and loader miss tracing"
```

---

### Task 3: Wiring CLI `--trace-loader` di Kedua Runner + Fixture PE64 Wave 4A & E2E Tests

**Files:**
- Modify: `crates/executable-runner/src/cli.rs` (tambah `--trace-loader` pada `Command::Run` dan `USAGE_TEXT`)
- Modify: `crates/executable-runner/src/main.rs` (pakai `SymbolRegistry::wave_four_a()` pada `inspect`, teruskan `loader_trace` ke `RunnerOptions`)
- Modify: `crates/wayland-runner/src/main.rs` (tambah `--trace-loader` + forward ke `forwarded_flags`, pakai `SymbolRegistry::wave_four_a()` pada `inspect`, aktifkan `LoaderTraceMode::MissesOnly` saat `--trace-loader` atau `--trace-symbols` aktif)
- Create: `fixtures/windows-m4/kernel32_m4.def`, `fixtures/windows-m4/wave4a_loader_forward_test.c`, `fixtures/windows-m4/build_m4_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs` (tambah `wave_four_a_loader_forwarding_and_trace_loader_passes_e2e`)

**Interfaces:**
- Consumes: Task 1–2 (`SymbolRegistry::wave_four_a()`, `LoaderTraceMode`, `RunnerOptions::loader_trace`, `advapi32.dll!SystemFunction036`)
- Produces:
  - CLI `win64-runner run --trace-loader ...` dan `win64-wayland-runner run --trace-loader ...`
  - Fixture PE64 `fixtures/windows-m4/build/wave4a_loader_forward_test.exe` memverifikasi:
    - `LoadLibraryW(L"kernelbase.dll")`, `LoadLibraryW(L"api-ms-win-core-fibers-l1-1-1.dll")`, `LoadLibraryW(L"ext-ms-win-ntuser-dialogbox-l1-1-0.dll")` non-nol;
    - `GetProcAddress(LoadLibraryA("advapi32.dll"), "SystemFunction036")` mengisi 32 byte acak non-nol;
    - `LoadLibraryW(L"missing_probe_4a.dll") == NULL` dan `GetProcAddress(hK32, "MissingProc4A") == NULL` mencetak `[LOAD-MISS]` dan `[PROC-MISS]` hanya saat `--trace-loader` aktif (Review Focus #4);
    - `PASS: wave4a-complete` + exit code `0`.

- [ ] **Step 1: Wire `--trace-loader` dan `wave_four_a()` di kedua runner, bangun fixture `wave4a_loader_forward_test.exe`**

- Jalankan `bash fixtures/windows-m4/build_m4_fixtures.sh`.

- [ ] **Step 2: Tambah test E2E di `crates/executable-runner/tests/end_to_end.rs`**

- `wave_four_a_loader_forwarding_and_trace_loader_passes_e2e`:
  - Jalankan `wave4a_loader_forward_test.exe` **tanpa** `--trace-loader`: pastikan exit `0`, stdout memuat `"PASS: wave4a-complete"`, dan stderr **tidak** memuat `"[LOAD-MISS]"` maupun `"[PROC-MISS]"`.
  - Jalankan **dengan** `--trace-loader`: pastikan exit `0`, stdout memuat `"PASS: wave4a-complete"`, dan stderr memuat `"[LOAD-MISS]"` (`missing_probe_4a.dll`) serta `"[PROC-MISS]"` (`MissingProc4A`).

- [ ] **Step 3: Build release workspace dan jalankan seluruh gerbang kualitas sebelum uji live HSR**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: 100% PASS, 0 warning.

- [ ] **Step 4: Commit Task 3**

```bash
git add crates/executable-runner/ crates/wayland-runner/ fixtures/windows-m4/
git commit -m "feat(m4-wave4a): wire --trace-loader CLI and add Wave 4A loader forwarding E2E fixture"
```

---

### Task 4: Uji Boot Live `StarRail.exe` dengan `--trace-loader`, Triage Tembus `UnityPlayer.dll` → DX11 Wayland, Laporan Wave 4A, & Final Review

**Files:**
- Modify (sesuai temuan empiris `[LOAD-MISS]`/`[PROC-MISS]`/`[STUB]`/`[CRASH]`): file terkait di `crates/linux-host/src/` dan/atau `crates/wayland-runner/src/` (setiap perbaikan wajib diawali unit test reproduksi RED→GREEN)
- Create: `docs/superpowers/reports/2026-12-29-milestone4-wave4a-report.md`

**Interfaces:**
- Consumes: Task 1–3 (`--trace-loader`, `kernelbase`/`api-ms-win-*`/`ext-ms-win-*` forwarding, `SystemFunction036`, zero-copy `.pdata`)
- Produces:
  - Diagnosa terverifikasi & perbaikan terarah (maks 2 iterasi TDD terfokus) untuk menembus `unityplayer.dll+0x1ada129` menuju `UnityMain` → jendela Wayland + DXVK DX11
  - Rekaman empiris panggilan SCM (`OpenSCManagerW`/`CreateServiceW`/`StartServiceW`) dan `DeviceIoControl` dari `mhypbase.dll` di laporan Wave 4A sebagai input langsung Wave 4B

- [ ] **Step 1: Jalankan uji boot live `StarRail.exe` 15 detik dengan `--trace-loader` + DXVK v3.2.1**

```bash
rm -rf /tmp/hsr_m4_prefix && mkdir -p /tmp/hsr_m4_prefix/drive_c/windows/system32 && \
cp -f /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/dxgi.dll \
      /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/d3d11.dll \
      /tmp/hsr_m4_prefix/drive_c/windows/system32/ && \
timeout 15s env WIN64_PREFIX=/tmp/hsr_m4_prefix \
  WIN64_PARENT_PROCESS=steam.exe \
  BLOCK_FIRST_REQ=1 \
  STUB_WINTRUST=1 \
  ./target/release/win64-wayland-runner run \
  --drive=D=/mnt/SSD_Data/GAME/HSR \
  --trace-loader \
  --trace-module=dxgi,d3d11,advapi32,wintrust,ws2_32,winhttp \
  /mnt/SSD_Data/GAME/HSR/StarRail.exe > /tmp/hsr_m4_15s.log 2>&1; echo "RC=$?"
```
Baca `/tmp/hsr_m4_15s.log` (`[LOAD-MISS]`, `[PROC-MISS]`, `[STUB]`, `[CRASH]`, `[AUDIO]`, pesan DXVK).

- [ ] **Step 2: Iterasi perbaikan terarah (maks 2 putaran TDD RED→GREEN) untuk menembus `UnityPlayer.dll` → `UnityMain` → DX11 Wayland**

- Untuk setiap root cause konkret yang teridentifikasi dari `[LOAD-MISS]`/`[PROC-MISS]`/`[STUB]`/`[CRASH]`, tulis unit test gagal terlebih dahulu (RED), implementasikan perbaikan minimal yang generik (nol hardcode nama game), verifikasi GREEN, rebuild release, lalu uji ulang 15 detik.
- Setelah uji 15 detik bebas crash awal dan mulai memuat DXVK / `GameAssembly.dll` / `mhypbase.dll`, naikkan ke uji **60 detik** (`timeout 60s`) untuk menangkap presentasi frame DX11 Wayland serta jejak SCM/`DeviceIoControl` `mhypbase.dll`.
- Pastikan tidak ada proses zombie tertinggal (`ps`), lalu bersihkan `/tmp/hsr_m4_prefix` dan log sementara di `/tmp/`.

- [ ] **Step 3: Jalankan gerbang kualitas penuh & audit statis `AGENTS.md`**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
readelf -d target/release/win64-runner | head -n 10
```
Pastikan 0 `#[allow]`, 0 `.unwrap()`/`.expect()` di 4 crate inti, 0 `libc`/grafis di 4 crate inti, dan 0 kebocoran `dolphin`/`shadow`.

- [ ] **Step 4: Tulis laporan Wave 4A, commit, dan jalankan final whole-branch review `pro`**

- Tulis `docs/superpowers/reports/2026-12-29-milestone4-wave4a-report.md` (hasil test, Miri, ukuran biner, daftar exact `[LOAD-MISS]`/`[PROC-MISS]`/`[STUB]` dari `StarRail.exe`, status boot DX11 Wayland aktual, dan daftar empiris panggilan SCM/`DeviceIoControl` untuk Wave 4B).
- Commit:
```bash
git add crates/ fixtures/windows-m4/ docs/superpowers/plans/2026-12-29-milestone4-wave4a-loader-diagnostics-unityplayer-dx11.md docs/superpowers/reports/2026-12-29-milestone4-wave4a-report.md
git commit -m "feat(m4-wave4a): add loader diagnostics, zero-copy pdata, and UnityPlayer live boot triage"
```
- Lanjutkan dengan final whole-branch review `pro` atas rentang `c085baa..HEAD`, lalu jalankan 1 fix pass TDD untuk seluruh temuan Critical/Important.
