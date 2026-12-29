# Chromium Split-Plane IPC Wave C Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup celah simbol/API-set yang membuat `ZFGameBrowser.exe` keluar (`ExitProcess(0xffffffff)`) sebelum modal login `StarRail.exe` tampil, menambah logging multi-proses bertag PID (`[PROC]`/`[PIPE]`/`[EXIT]`/`[CRASH]`), menambal kebocoran/risiko reuse handle `SetWaitableTimer` (`2138d13`), lalu menuntaskan verifikasi live **modal login → Verifikasi Keamanan** di Wayland tanpa proses zombie.

**Architecture:** Tetap memakai arsitektur Split-Plane Wave A/B (`AF_UNIX`, `MAP_SHARED`, `bInheritHandles`, `SCM_RIGHTS`, `JobObject`) tanpa daemon terpusat. Wave C menambah forwarding API-set di `SymbolRegistry::canonicalize_library_name`, handler runtime kecil & akurat untuk `kernel32.dll`/`ntdll.dll`/`user32.dll` (status error Windows asli, bukan stub `TRUE` palsu), cleanup `WAITABLE_TIMERS` saat `CloseHandle`, dan tag PID ringan pada diagnostik IPC/exit sebelum uji live `StarRail.exe`.

**Tech Stack:** Rust (`#![no_std]` pada 4 crate inti, `std` hanya di `wayland-runner`), Linux raw syscall (`sys_getpid`, `/dev/ntsync`), Wayland-only, `cargo test`, `clippy -D warnings`, `miri` pada crate inti.

**Spec:** [2026-12-29-chromium-ipc-split-plane-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-chromium-ipc-split-plane-design.md) (§4.4 Wave C)

## Global Constraints

- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib tetap 100% `#![no_std]` tanpa `std`/`libc`/dependensi baru di `Cargo.toml`.
- Header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`; nol kata `dolphin`/`shadow` di luar header baris 1; nol `#[allow(...)]`/`#![allow(...)]`; `dead_code = "deny"`; nol `.unwrap()`/`.expect()` di 4 crate inti.
- Disiplin Tipe Data & ABI: fixed-width `#[repr(C)]` + `const _: () = assert!(size_of::<...>() == ...)`, `checked_*`/`TryFrom`, komentar Linux kernel-doc + `// SAFETY:`.
- Nol hardcode nama game/plugin (jangan tambahkan shim khusus `ZFGameBrowser.exe` atau `StarRail.exe`).
- Dilarang menyentuh repo `dolphin-proton`, dilarang memodifikasi `/mnt/SSD_Data/GAME/HSR`, dilarang menyimpan/mengotomatisasi kredensial login, dilarang push ke remote.
- `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test`; `win64-runner` wajib tetap 100% statis (`readelf -d`).

## Review Focus

1. **`LoadLibrary("api-ms-win-appmodel-runtime-l1-1-2")` tanpa ekstensi `.dll`:** `module_loader.rs` menambah `.dll` sebelum memanggil `canonicalize_library_name`; uji kedua bentuk (dengan & tanpa `.dll`, campuran huruf besar/kecil) serta pastikan nama kustom tak dikenal tidak ikut ter-forward.
2. **Kontrak `GetCurrentPackageId`, `IsWow64Process2`, `GetProcessMitigationPolicy`, `IsValidLocaleName` saat pointer output null / buffer terlalu kecil:** `GetCurrentPackageId` wajib mengembalikan `APPMODEL_ERROR_NO_PACKAGE (15700)` bahkan ketika `bufferLength` non-null dan `*bufferLength == 0` atau `buffer == NULL`; `IsWow64Process2` menulis `IMAGE_FILE_MACHINE_UNKNOWN (0)` dan `IMAGE_FILE_MACHINE_AMD64 (0x8664)` hanya jika pointer non-null; `GetProcessMitigationPolicy` mengembalikan `0` + `ERROR_INVALID_PARAMETER (87)` untuk buffer null/terlalu kecil dan `0` + `ERROR_NOT_SUPPORTED (50)` untuk policy lain (atau struct zeroed yang valid untuk query aman) agar Chromium tidak membaca sampah stack.
3. **Kontrak `NtCreateKey`/`NtOpenKeyEx`/`NtQueryKey`/`NtEnumerateKey`/`NtQueryValueKey`/`NtSetValueKey`/`NtDeleteKey`/`NtClose` di `ntdll.dll`:** Chromium memanggil `GetProcAddress(ntdll.dll, "Nt...")` untuk hook/registry fallback; jika dikembalikan `STATUS_OBJECT_NAME_NOT_FOUND (0xC000_0034)` / `STATUS_INVALID_HANDLE (0xC000_0008)` / `STATUS_NOT_IMPLEMENTED (0xC000_0002)` secara konsisten tanpa menulis ke pointer null, Chromium jatuh balik dengan aman (tanpa `SIGSEGV` atau menganggap handle sampah valid).
4. **Race/handle-reuse pada `SetWaitableTimer` (`2138d13`):** Jika timer ditutup lalu `Handle` + `NtSyncObjectId` (fd Linux) dipakai ulang oleh `CreateEventW` baru, worker lama dari `WAITABLE_TIMERS` tidak boleh men-signal event baru tersebut; pastikan `CloseHandle` membatalkan & menghapus entri dari `WAITABLE_TIMERS` di luar `FutexLock` runtime.
5. **Log multi-proses tanpa membanjiri jalur panas:** `[PROC]` dan `[PIPE]` hanya aktif saat `--trace-loader` hidup (atau `trace_loader_enabled()`), sementara `[EXIT pid=...]`/`[CRASH pid=...]` selalu bertag PID dan bebas alokasi heap di signal handler `[CRASH]`.

---

### Task 1: Forwarding API-Set (`appmodel`, `package-current`, `downlevel-shell32`)

**Files:**
- Modify: `crates/windows-runtime/src/symbol_registry.rs:1724-1750`
- Test: `crates/windows-runtime/src/symbol_registry.rs` (unit test di `mod tests`)

**Interfaces:**
- Consumes: `SymbolRegistry::canonicalize_library_name(lowercase_library: &str) -> &str`
- Produces: forwarding deterministik `#![no_std]` tanpa alokasi:
  - `api-ms-win-appmodel-runtime-*` → `"kernel32.dll"`
  - `ext-ms-win-kernel32-package-current-*` → `"kernel32.dll"`
  - `api-ms-win-downlevel-shell32-*` → `"shell32.dll"`

- [ ] **Step 1: Tulis unit test gagal di `crates/windows-runtime/src/symbol_registry.rs`**

```rust
#[test]
fn symbol_registry_canonicalizes_wave_c_appmodel_and_downlevel_shell32() {
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel-runtime-l1-1-1.dll"),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel-runtime-l1-1-2.dll"),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("ext-ms-win-kernel32-package-current-l1-1-0.dll"),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-downlevel-shell32-l1-1-0.dll"),
        "shell32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel_custom.dll"),
        "api-ms-win-appmodel_custom.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-downlevel-custom-l1-1-0.dll"),
        "api-ms-win-downlevel-custom-l1-1-0.dll"
    );
}
```

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p windows-runtime symbol_registry_canonicalizes_wave_c`
Expected: FAIL (mengembalikan nama asli, bukan `"kernel32.dll"`/`"shell32.dll"`).

- [ ] **Step 3: Perbarui `SymbolRegistry::canonicalize_library_name` di `crates/windows-runtime/src/symbol_registry.rs`**

Tambahkan tiga cabang prefix tepat di `canonicalize_library_name`:
- `lowercase_library.starts_with("api-ms-win-appmodel-runtime-")` → `"kernel32.dll"`
- `lowercase_library.starts_with("ext-ms-win-kernel32-package-current-")` → `"kernel32.dll"`
- `lowercase_library.starts_with("api-ms-win-downlevel-shell32-")` → `"shell32.dll"`

- [ ] **Step 4: Verifikasi test + Miri `windows-runtime`**

Run: `cargo test -p windows-runtime symbol_registry_canonicalizes_wave_c && cargo +nightly miri test -p windows-runtime symbol_registry_canonicalizes_wave_c`
Expected: PASS (0 error, 0 UB).

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/symbol_registry.rs
git commit -m "feat(windows-runtime): forward appmodel, package-current, and downlevel-shell32 API sets"
```

---

### Task 2: Simbol Hilang CEF/Chromium (`kernel32.dll`, `ntdll.dll`, `user32.dll`)

**Files:**
- Modify: `crates/linux-host/src/cef_os_wave5b.rs` (tambah `GetCurrentPackageId`, `IsValidLocaleName`, `IsWow64Process2`, `GetProcessMitigationPolicy`, `RtlCaptureStackBackTrace` di `resolve_kernel32_wave5b_symbol`)
- Modify: `crates/linux-host/src/dxvk_support_api.rs` (tambah `RtlCaptureStackBackTrace`, `NtCreateKey`, `NtOpenKeyEx`, `NtClose`, `NtQueryKey`, `NtEnumerateKey`, `NtQueryValueKey`, `NtSetValueKey`, `NtDeleteKey` di `resolve_ntdll_symbol`)
- Modify: `crates/wayland-runner/src/user32_wave5b.rs` (tambah `SetProcessDpiAwarenessContext`, `SetProcessDpiAwarenessInternal` di `resolve_user32_wave5b_symbol`)
- Check: `crates/linux-host/src/kernel32_wave3a_stubs.rs` (pastikan `RtlCaptureStackBackTrace` di `kernel32.dll` tetap mengembalikan `0` dengan aman dan tidak konflik dengan fallback `ntdll.dll`)

**Interfaces:**
- Consumes: `resolve_kernel32_wave5b_symbol`, `resolve_ntdll_symbol`, `resolve_user32_wave5b_symbol`, `win64_close_handle` (untuk `NtClose`)
- Produces (ABI `extern "win64"`):
  - `kernel32.dll!GetCurrentPackageId(buffer_len: *mut u32, buffer: *mut u8) -> i32` — mengembalikan `15700` (`APPMODEL_ERROR_NO_PACKAGE`); jika `buffer_len` non-null tulis `0`.
  - `kernel32.dll!IsValidLocaleName(name: *const u16) -> i32` — `1` bila non-null & UTF-16LE non-kosong berformat BCP-47 dasar (huruf ASCII / `-` / digit, panjang <= 85), selain itu `0`.
  - `kernel32.dll!IsWow64Process2(process: u64, process_machine: *mut u16, native_machine: *mut u16) -> i32` — `0` + `ERROR_INVALID_PARAMETER` jika `process_machine` null atau `native_machine` null; jika valid tulis `*process_machine = 0` (`IMAGE_FILE_MACHINE_UNKNOWN`) dan `*native_machine = 0x8664` (`IMAGE_FILE_MACHINE_AMD64`), return `1`.
  - `kernel32.dll!GetProcessMitigationPolicy(process: u64, policy: i32, buffer: *mut u8, length: usize) -> i32` — `0` + `ERROR_INVALID_PARAMETER` jika `buffer.is_null()` atau `length == 0`; nol-kan `length` byte (tanpa policy aktif) atau kembalikan `0` + `ERROR_INVALID_PARAMETER` bila `length > 64`, lalu return `1` untuk query standar `0..=15` (`ProcessDEPPolicy` dst. semuanya disabled/default).
  - `ntdll.dll!RtlCaptureStackBackTrace(frames_to_skip: u32, frames_to_capture: u32, back_trace: *mut u64, back_trace_hash: *mut u32) -> u16` — jika `back_trace_hash` non-null tulis `0`, kembalikan `0` (aman tanpa membaca frame tak valid).
  - `ntdll.dll!NtCreateKey`, `NtOpenKeyEx`, `NtQueryKey`, `NtEnumerateKey`, `NtQueryValueKey`, `NtSetValueKey`, `NtDeleteKey` — mengembalikan `STATUS_OBJECT_NAME_NOT_FOUND (0xC000_0034)` (open/delete) atau `STATUS_INVALID_HANDLE (0xC000_0008)` (query/enum/set) dengan `result_length` di-zero bila non-null; `ntdll.dll!NtClose(handle: u64) -> u32` — tutup handle valid lewat `win64_close_handle` (return `0` / `STATUS_SUCCESS`, selain itu `0xC000_0008` / `STATUS_INVALID_HANDLE`).
  - `user32.dll!SetProcessDpiAwarenessContext(value: isize) -> i32` — terima nilai DPI awareness valid (`-1..=-5`), return `1`; nilai lain return `0`.
  - `user32.dll!SetProcessDpiAwarenessInternal(value: u32) -> i32` — terima `0..=2`, return `0` (`S_OK`); selain itu `i32::from_ne_bytes(0x8007_0057u32.to_ne_bytes())` (`E_INVALIDARG`).

- [ ] **Step 1: Tulis unit test gagal di `cef_os_wave5b.rs`, `dxvk_support_api.rs`, dan `user32_wave5b.rs`**

Uji masing-masing resolver + kontrak return/out-param (termasuk pointer null, buffer length 0/berlebih, `APPMODEL_ERROR_NO_PACKAGE = 15700`, `IMAGE_FILE_MACHINE_AMD64 = 0x8664`, `STATUS_INVALID_HANDLE = 0xC000_0008`, `STATUS_OBJECT_NAME_NOT_FOUND = 0xC000_0034`, `NtClose` pada handle invalid vs event valid, `SetProcessDpiAwarenessContext(-4) == 1`, `SetProcessDpiAwarenessInternal(2) == 0`).

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host chromium_wave_c && cargo test -p wayland-runner user32_wave_c_dpi`
Expected: FAIL (`missing GetCurrentPackageId` / `missing NtCreateKey` / `missing SetProcessDpiAwarenessContext`).

- [ ] **Step 3: Implementasikan handler minimal & daftarkan ke masing-masing resolver**

Tambahkan fungsi `extern "win64"` beserta doc comment kernel-doc & `// SAFETY:` di:
- `crates/linux-host/src/cef_os_wave5b.rs` (`GetCurrentPackageId`, `IsValidLocaleName`, `IsWow64Process2`, `GetProcessMitigationPolicy`, `RtlCaptureStackBackTrace`)
- `crates/linux-host/src/dxvk_support_api.rs` (`RtlCaptureStackBackTrace`, `NtCreateKey`, `NtOpenKeyEx`, `NtClose`, `NtQueryKey`, `NtEnumerateKey`, `NtQueryValueKey`, `NtSetValueKey`, `NtDeleteKey`)
- `crates/wayland-runner/src/user32_wave5b.rs` (`SetProcessDpiAwarenessContext`, `SetProcessDpiAwarenessInternal`)

Catatan kritis: jangan ekspor `RtlDecodePointer` di `ntdll.dll` (sesuai komentar di `dxvk_support_api.rs:352`).

- [ ] **Step 4: Jalankan test untuk memastikan hijau**

Run: `cargo test -p linux-host chromium_wave_c && cargo test -p wayland-runner user32_wave_c_dpi`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/cef_os_wave5b.rs crates/linux-host/src/dxvk_support_api.rs crates/wayland-runner/src/user32_wave5b.rs
git commit -m "feat(runtime): add missing Chromium/CEF kernel32, ntdll, and user32 compatibility APIs"
```

---

### Task 3: Cleanup `SetWaitableTimer` Saat `CloseHandle` (Perbaikan Hazard Reuse `2138d13`)

**Files:**
- Modify: `crates/linux-host/src/iocp_threadpool_api.rs:1390-1575`
- Modify: `crates/linux-host/src/win64_api.rs` (`CloseOutcome` + `win64_close_handle` & `win64_duplicate_handle` saat `DUPLICATE_CLOSE_SOURCE` melepas timer di luar `FutexLock`)

**Interfaces:**
- Consumes: `WAITABLE_TIMERS`, `WaitableTimerShared`, `CloseOutcome`
- Produces: `pub(crate) fn release_waitable_timer_for_handle(handle: u64, timer_id: NtSyncObjectId)` — menghapus entri matching dari `WAITABLE_TIMERS`, menaikkan `generation` (membatalkan worker aktif), lalu men-signal `stop_event` bila ada (aman dipanggil di luar `FutexLock` runtime).

- [ ] **Step 1: Tulis unit test gagal `iocp_waitable_timer_close_invalidates_worker_and_evicts_entry` di `crates/linux-host/src/iocp_threadpool_api.rs`**

Buat auto-reset timer dengan delay relatif 40 ms (`-400_000`), panggil `SetWaitableTimer`, langsung panggil `win64_close_handle(timer)`, verifikasi jumlah entri `WAITABLE_TIMERS` untuk handle tersebut adalah `0` dan tunggu 60 ms tidak memicu error/panic.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host iocp_waitable_timer_close_invalidates`
Expected: FAIL (entri masih tertinggal di `WAITABLE_TIMERS`).

- [ ] **Step 3: Implementasikan `release_waitable_timer_for_handle` & sambungkan di `win64_api.rs`**

- Di `crates/linux-host/src/iocp_threadpool_api.rs`: tambah `pub(crate) fn release_waitable_timer_for_handle(handle: u64, timer_id: NtSyncObjectId)` yang mem-pop matching entry dari `WAITABLE_TIMERS`, menaikkan `generation`, mengambil `stop_event`, lalu memanggil `with_runtime(|s| s.ntsync.set_event(ev.0))` **di luar** lock `WAITABLE_TIMERS`.
- Di `crates/linux-host/src/win64_api.rs`: tambahkan `timer_ref: Option<(u64, NtSyncObjectId)>` pada `CloseOutcome`, isi saat menutup `HandleEntry::NtSyncEvent(id)` (hanya jika tidak merusak performa, `release_waitable_timer_for_handle` cepat saat `WAITABLE_TIMERS` kosong — cek `WAITABLE_TIMERS` atau helper `has_waitable_timers()` atomik agar fast-path event biasa nol lock!), dan panggil di luar `FutexLock` pada `win64_close_handle` & `win64_duplicate_handle` (`DUPLICATE_CLOSE_SOURCE`).

- [ ] **Step 4: Jalankan test untuk memastikan hijau**

Run: `cargo test -p linux-host iocp_waitable_timer`
Expected: PASS (termasuk test `2138d13` lama dan test cleanup baru).

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/iocp_threadpool_api.rs crates/linux-host/src/win64_api.rs
git commit -m "fix(linux-host): evict and cancel SetWaitableTimer workers on CloseHandle"
```

---

### Task 4: Diagnostik Multi-Proses Bertag PID (`[EXIT]`, `[CRASH]`, `[PROC]`, `[PIPE]`)

**Files:**
- Modify: `crates/linux-host/src/win64_api.rs:1240-1255` (tag `pid=<pid>` pada `[EXIT]`)
- Modify: `crates/linux-host/src/crash_handler.rs:228-245` (tag `pid=<pid>` bebas alokasi pada `[CRASH]`)
- Modify: `crates/linux-host/src/kernel32_wave3a.rs:2150-2205` (log `[PROC pid=...] CreateProcessW(...)` saat `loader_trace` aktif)
- Modify: `crates/linux-host/src/cef_os_wave5b.rs` (`create_named_pipe_inner`, `k32_connect_named_pipe`, `open_named_pipe_client_with_inherit`: log `[PIPE pid=...] ...` saat `loader_trace` aktif)

**Interfaces:**
- Consumes: `crate::syscall::sys_getpid()`, `crate::win64_api::trace_loader_enabled()` (atau helper `is_loader_trace_enabled()`)
- Produces: format log deterministik:
  - `[EXIT pid=<u32>] ExitProcess(0x<hex>)`
  - `[CRASH pid=<u32>] ...` (stack buffer murni, 0 heap alloc)
  - `[PROC pid=<u32>] CreateProcessW(inherit=<bool>, child_pid=<u32>, cmd="<truncated 256B>")` (atau `FAILED err=<u32>`)
  - `[PIPE pid=<u32>] create|connect|open name="<name>" mode=msg|byte res=<ok|err>`

- [ ] **Step 1: Tulis unit test gagal formatter PID di `crash_handler.rs` (dan/atau helper format di `cef_os_wave5b.rs`)**

Verifikasi `format_crash_report_line` (atau output helper yang sudah ada di `crash_handler.rs`) memuat `[CRASH pid=` diikuti PID proses aktif tanpa alokasi heap, dan pastikan `format_proc_trace_line` memotong cmdline panjang ke batas aman (<= 256 byte) tanpa memutus UTF-8 char boundary.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host crash_handler_formats`
Expected: FAIL (belum mengandung `pid=`).

- [ ] **Step 3: Implementasikan tag PID di `win64_api.rs`, `crash_handler.rs`, `kernel32_wave3a.rs`, dan `cef_os_wave5b.rs`**

Jaga `[EXIT]` dan `[CRASH]` bebas alokasi heap (stack buffer + `sys_write(2, ...)`). Gating `[PROC]`/`[PIPE]` mengikuti flag `--trace-loader` yang sudah ada.

- [ ] **Step 4: Jalankan test + clippy**

Run: `cargo test -p linux-host crash_handler && cargo test -p linux-host cef_os_wave5b && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/win64_api.rs crates/linux-host/src/crash_handler.rs crates/linux-host/src/kernel32_wave3a.rs crates/linux-host/src/cef_os_wave5b.rs
git commit -m "feat(diag): add PID tags to EXIT/CRASH and --trace-loader PROC/PIPE logs"
```

---

### Task 5: Verifikasi Live `StarRail.exe` (Modal Login → Verifikasi Keamanan) & Gerbang Kualitas

**Files:**
- Tidak ada kode baru kecuali ditemukan bloker live tambahan dari log `[PROC]`/`[PIPE]`/`[EXIT]`/`[CRASH]` `ZFGameBrowser.exe` — setiap bloker live diperbaiki dengan siklus TDD (RED → GREEN) generik tanpa hardcode nama game.

- [ ] **Step 1: Build release terbaru**

Run: `cd /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow && cargo build --release --workspace`
Expected: Finished cleanly, 0 error.

- [ ] **Step 2: Uji smoke standalone `ZFGameBrowser.exe` (sebelum game penuh)**

Run: `timeout 5 ./target/release/win64-wayland-runner run --prefix=/tmp/hsr_live --drive=D=/mnt/SSD_Data/GAME/HSR --trace-loader -- /mnt/SSD_Data/GAME/HSR/StarRail_Data/Plugins/x86_64/ZFGameBrowser.exe`
Expected: 0 `[LOAD-MISS]` untuk `api-ms-win-appmodel-runtime-l1-1-2` dan `api-ms-win-downlevel-shell32-l1-1-0.dll`, 0 `[PROC-MISS]` untuk `Nt*Key`/`RtlCaptureStackBackTrace`/`GetCurrentPackageId`/`IsValidLocaleName`/`IsWow64Process2`/`GetProcessMitigationPolicy`/`SetProcessDpiAwareness*`, serta `[EXIT pid=<N>]` bertag PID.

- [ ] **Step 3: Uji live `StarRail.exe` dengan `--trace-loader`**

Jalankan `StarRail.exe` (dengan prefix `/tmp/hsr_live`, `--drive=D=/mnt/SSD_Data/GAME/HSR`, `--emulate-parent-process=steam.exe`, `--block-first-net-req`, `--stub-wintrust`, `--driver-mode=safe`, `--trace-loader`) ke log scratch; cek `[PROC pid=...]`, `[PIPE pid=...]`, dan `[EXIT pid=...]` saat modal login tampil.
- Jika `ZFGameBrowser.exe` masih keluar/gagal, perbaiki akar masalah spesifik dari log PID-tagged tersebut secara TDD lalu ulangi Step 1–3.
- Jika modal login tampil normal, serahkan login interaktif ke pengguna untuk menguji **Start game → Verifikasi Keamanan** (tidak mengotomatisasi/menyimpan kredensial).

- [ ] **Step 4: Gerbang kualitas penuh (`AGENTS.md`)**

Run:
```bash
timeout 90 cargo test --workspace --quiet \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo build --release --workspace \
  && cargo +nightly miri test -p portable-executable -p windows-runtime \
  && readelf -d target/release/win64-runner
```
Expected: semua test PASS, 0 clippy warning, Miri 0 UB, `win64-runner` 100% statis, audit statis `AGENTS.md` bersih, dan 0 proses zombie `StarRail`/`ZFGameBrowser`/`win64-wayland-runner` setelah ditutup.
