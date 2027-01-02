# Wave 1: Sistem Debug Opt-in (`DEBUG_INFO=1`) & Pemisahan Modul Debug Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menjadikan seluruh runtime `Dolphin-Shadow` 100% senyap (0 byte debug `stderr`) saat game berjalan normal tanpa `DEBUG_INFO=1`, menyatukan seluruh kanal diagnostik di balik satu flag `DEBUG_INFO=1`, dan memisahkan seluruh kode debug/trace/crash ke modul `debug/` terpusat per crate.

**Architecture:** Memindahkan infrastruktur diagnostik, tracing, stub logging, `CallRing`, dan crash handler keluar dari file produksi `linux-host` (`state.rs`, `traced_stub.rs`, `thread/context.rs`, `platform/crash_handler.rs`, `kernel32/common.rs`) ke modul `#![no_std]` baru `crates/linux-host/src/debug/{mod,trace,stub_log,call_ring,crash,crash_format}.rs` yang dikendalikan satu `AtomicBool` + helper `#[cold] #[inline(never)]`. Pada `wayland-runner`, `crates/wayland-runner/src/debug.rs` membaca `DEBUG_INFO=1` sekali sebelum thread apa pun dimulai, menyetel mute default DXVK/vkd3d (`none`), dan menggantikan seluruh `eprintln!` debug serta env lama (`WIN64_TRACE*`, `DS_ULW_LOG`, `DS_WINE_DBG`); pada `executable-runner`, `_start()` meneruskan `envp` ke `runner_main` untuk menghormati `DEBUG_INFO=1`.

**Tech Stack:** Rust Edition 2024 (`#![no_std]` di 4 crate inti + `std` di `wayland-runner`), `smallvec`, atomic lock-free (`AtomicBool`), Linux x86-64 raw syscalls, Miri (`portable-executable` & `windows-runtime`), `cargo clippy -D warnings`.

**Spec:** [docs/superpowers/specs/2027-01-02-debug-opt-in-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2027-01-02-debug-opt-in-design.md)

## Global Constraints

- Header wajib baris pertama setiap file `.rs`: `// Copyright (c) budicuy by dolphin developer 2026`.
- Nol `#[allow(...)]`, nol `.unwrap()`, nol `.expect()`, nol `warnings`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `undocumented_unsafe_blocks = "deny"`.
- Seluruh crate selain `wayland-runner` dan integration tests wajib `#![no_std]` tanpa `std`/`libc`.
- Dilarang memakai kata `dolphin`, `shadow`, `wave*`, `m1..m9`, `phase*`, `round*`, `MILESTONE_*` pada nama folder, file, modul, tipe, fungsi, konstanta, dan unit test baru di `crates/`.
- Batas ukuran file: soft target `<= 600` baris, hard cap `<= 1.000` baris kode produksi non-test dan `<= 1.200` baris total per file `.rs` (perhatikan khusus `msvcrt/memory_io.rs` yang berada di 992 baris produksi).
- Setiap item publik/non-trivial memiliki komentar gaya Linux kernel-doc; setiap blok `unsafe` memiliki `// SAFETY:` dengan invarian runtime konkret.
- Nilai opt-in ketat `DEBUG_INFO == "1"` (kosong, `"0"`, `"true"`, `"1 "`, atau unset = OFF).
- Output `stdout` console guest (`WriteFile(STD_OUTPUT_HANDLE)`/`puts`), CLI `USAGE`/`doctor`/`inspect`, serta crash fatal (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS`, `[MISSING]` exit 127, `[UNHANDLED]` exit 1, `[ABORT]` exit 134/code) tetap tercetak.
- Seluruh perubahan wajib melalui siklus TDD (RED → GREEN), `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +nightly miri test -p portable-executable -p windows-runtime`, dan `wayland-runner` test dijalankan dengan `-- --test-threads=1`.
- Dilarang menyentuh `/home/budicuy/Game/wuwa/`, `/mnt/SSD_Data/GAME/*`, atau menghapus `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` maupun shader cache GPU.

## Review Focus

1. **Nilai `DEBUG_INFO` non-`"1"` (unset, `""`, `"0"`, `"true"`, `"1 "`):** Harus selalu OFF agar user tidak kebanjiran 290k baris log secara tidak sengaja — dipin di Task 1 (`debug_parse_env_accepts_only_literal_one`) dan Task 4 (`debug_parse_wayland_env_accepts_only_literal_one`).
2. **Override eksplisit user terhadap `DXVK_LOG_LEVEL` / `VKD3D_DEBUG` saat `DEBUG_INFO` OFF:** `debug::init_from_env()` tidak boleh menimpa variabel yang sudah diset eksplisit oleh user di shell — dipin di Task 4 (`debug_sidecar_env_preserves_explicit_user_overrides`).
3. **Mutasi flag `SEEN` pada `log_traced_stub_once` saat `DEBUG_INFO` OFF:** Panggilan stub saat debug mati tidak boleh mengubah `seen` menjadi `true`, agar panggilan pertama saat debug diaktifkan tetap tercatat — dipin di Task 1 (`debug_disabled_suppresses_stub_log_without_mutating_seen`).
4. **Pemisahan `--trace-symbols` vs `--trace-loader` saat `DEBUG_INFO` OFF:** `--trace-symbols` tidak boleh diam-diam menyalakan `[LOAD-MISS]`/`[PROC-MISS]`, dan `--trace-loader` tidak boleh menyalakan `debug_emit!` umum (`[EXIT]`/`[SCM]`/`[SYNC]`) — dipin di Task 2 (`loader_trace_flag_does_not_enable_general_debug_emit`) dan Task 4 (`wayland_cli_trace_symbols_does_not_enable_loader_trace`).
5. **Alignment stack `_start()` dan `envp` null/kosong pada `executable-runner` `#![no_std]`:** Penghitungan `envp` wajib dilakukan sebelum `and rsp, -16`, dan parser `envp` wajib aman bila pointer null atau tanpa entri `DEBUG_INFO` — dipin di Task 5 (`executable_runner_envp_parser_handles_empty_missing_and_debug_info_one`).

---

## Peta File Wave 1

- **Buat baru:**
  - `crates/linux-host/src/debug/mod.rs` — switch atomik `DEBUG_INFO_ENABLED`, parser `DEBUG_INFO=1`, cold emitters (`emit_bytes`, `emit_fatal_bytes`, `emit_fmt`), makro `debug_emit!`, lock serialisasi test.
  - `crates/linux-host/src/debug/stub_log.rs` — pindahan dari `runtime/traced_stub.rs` dengan gate `DEBUG_INFO` + pure helper `log_traced_stub_once_with_enabled`.
  - `crates/linux-host/src/debug/call_ring.rs` — pindahan `CallRing` (32 slot) dari `runtime/thread/context.rs`.
  - `crates/linux-host/src/debug/trace.rs` — pindahan state/emitter `[CALL]`, `[LOAD-MISS]`, `[PROC-MISS]` dari `runtime/state.rs`.
  - `crates/linux-host/src/debug/crash.rs` & `crates/linux-host/src/debug/crash_format.rs` — pindahan & pemecahan `platform/crash_handler.rs` (987 baris → dua file <= 600 baris) + `ExitProcess` stack-walk dari `kernel32/common.rs`.
  - `crates/wayland-runner/src/debug.rs` — pembacaan `DEBUG_INFO=1`, pengaturan env sidecar DXVK/vkd3d, dan makro `debug_log!`.
- **Hapus setelah migrasi:**
  - `crates/linux-host/src/runtime/traced_stub.rs`
  - `crates/linux-host/src/platform/crash_handler.rs`
- **Modifikasi utama:**
  - `crates/linux-host/src/{lib.rs, runtime/mod.rs, runtime/state.rs, runtime/image_loader.rs, runtime/module_loader/imports.rs, runtime/thread/{context.rs, bootstrap.rs, suspend.rs, tests_context.rs}, platform/{mod.rs, nt_syscall_trap.rs}, ipc/shared_sync.rs}`
  - `crates/linux-host/src/win32/{kernel32/{common,ext_path,ext_mapping,ext_process,ext_types,module_fls,resources,seh,seh_hw,stubs_actctx,sync,time_file}.rs, ntdll/{mod,file_section,process_info,sync_io}.rs, advapi32/scm.rs, msvcrt/{memory_io,stdio_str_ext}.rs, misc/os_support.rs, ntoskrnl/mod.rs}` + update import `traced_stub` → `debug::stub_log`.
  - `crates/wayland-runner/src/{main.rs, backend/vulkan/bridge.rs, win32/ole/wasapi.rs, win32/winhttp/{request,session,transport}.rs, win32/user32/{clipboard_timer,controls,input_cursor,state,window}.rs}` + update import `traced_stub` → `debug::stub_log`.
  - `crates/executable-runner/src/main.rs` & `crates/executable-runner/tests/e2e_process_ipc_net.rs`.
  - `AGENTS.md` (§10 peta direktori kanonik).

---

### Task 1: Fondasi Modul `crates/linux-host/src/debug/` (`mod.rs`, `stub_log.rs`, `call_ring.rs`)

**Files:**
- Create: `crates/linux-host/src/debug/mod.rs`
- Create: `crates/linux-host/src/debug/stub_log.rs`
- Create: `crates/linux-host/src/debug/call_ring.rs`
- Delete: `crates/linux-host/src/runtime/traced_stub.rs`
- Modify: `crates/linux-host/src/lib.rs:10-20`
- Modify: `crates/linux-host/src/runtime/mod.rs:1-14`
- Modify: `crates/linux-host/src/runtime/thread/context.rs:1-60,460-545`
- Modify: seluruh pemanggil `crate::runtime::traced_stub` / `linux_host::runtime::traced_stub` (di `linux-host/src/win32/` & `wayland-runner/src/win32/{gdi32/stubs,ole/oleaut32,user32/clipboard_timer,user32/stubs}.rs`) → `debug::stub_log`.

**Interfaces:**
- Consumes: `crate::platform::syscall::{FileDescriptor, sys_write}`, `crate::runtime::sync_primitives::FutexLock` (khusus `#[cfg(test)]`).
- Produces:
  - `linux_host::debug::is_enabled() -> bool` (`#[inline]`)
  - `linux_host::debug::set_enabled(enabled: bool)`
  - `linux_host::debug::parse_debug_info_env(value: &[u8]) -> bool`
  - `linux_host::debug::env_entries_enable_debug(entries: &[&[u8]]) -> bool` (dipakai bersama oleh `executable-runner` `#![no_std]` karena `win64-runner` memiliki `test = false`)
  - `linux_host::debug::emit_bytes(bytes: &[u8])` (`#[cold] #[inline(never)]`)
  - `linux_host::debug::emit_fatal_bytes(bytes: &[u8])` (`#[cold] #[inline(never)]`)
  - `linux_host::debug::emit_fmt(args: core::fmt::Arguments<'_>)` (`#[cold] #[inline(never)]`)
  - `crate::debug_emit!(...)` (macro internal mengevaluasi `if $crate::debug::is_enabled()` sebelum `format_args!`)
  - `linux_host::debug::stub_log::{StubReturnKind, log_traced_stub_once, log_traced_stub_once_with_enabled}` & `linux_host::define_traced_stub!`
  - `linux_host::debug::call_ring::{CallRing, CALL_RING_CAPACITY}`
  - `#[cfg(test)] pub(crate) fn with_debug_flag_for_test<R>(enabled: bool, f: impl FnOnce() -> R) -> R` (RAII guard terserialisasi `FutexLock` untuk mencegah race paralel di `cargo test -p linux-host`).

- [ ] **Step 1: Tulis unit test RED untuk `debug` core, `stub_log`, dan `call_ring`**

Tambahkan modul `#[cfg(test)] mod tests` di `crates/linux-host/src/debug/mod.rs` (dan deklarasikan `pub mod debug;` di `crates/linux-host/src/lib.rs`) dengan test berikut sebelum implementasi penuh:

```rust
#[test]
fn debug_parse_env_accepts_only_literal_one() {
    assert!(parse_debug_info_env(b"1"));
    assert!(!parse_debug_info_env(b""));
    assert!(!parse_debug_info_env(b"0"));
    assert!(!parse_debug_info_env(b"2"));
    assert!(!parse_debug_info_env(b"true"));
    assert!(!parse_debug_info_env(b"1 "));
    assert!(!parse_debug_info_env(b" 1"));
}

#[test]
fn debug_disabled_suppresses_stub_log_without_mutating_seen() {
    let seen = core::sync::atomic::AtomicBool::new(false);
    assert!(!stub_log::log_traced_stub_once_with_enabled(false, false, "wldap32.dll", "#14", 0, &seen));
    assert!(!seen.load(core::sync::atomic::Ordering::Acquire));
    assert!(stub_log::log_traced_stub_once_with_enabled(true, false, "wldap32.dll", "#14", 0, &seen));
    assert!(seen.load(core::sync::atomic::Ordering::Acquire));
    assert!(!stub_log::log_traced_stub_once_with_enabled(true, false, "wldap32.dll", "#14", 0, &seen));
}

#[test]
fn call_ring_formats_entries_and_returns_zero_when_empty() {
    let mut ring = call_ring::CallRing::new();
    let mut out = [0u8; 256];
    assert_eq!(ring.format_into(&mut out), 0);
    ring.record("kernel32.dll", "CreateFileW", 0x42);
    let n = ring.format_into(&mut out);
    let text = core::str::from_utf8(&out[..n]).unwrap_or("");
    assert!(text.contains("[RING] recent Win32 calls:\n"));
    assert!(text.contains("kernel32.dll!CreateFileW -> 0x42\n"));
}
```

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host debug::tests`
Expected: FAIL (modul/fungsi belum diimplementasikan).

- [ ] **Step 3: Implementasikan `debug/mod.rs`, `debug/stub_log.rs`, `debug/call_ring.rs` dan migrasikan `traced_stub` serta `CallRing`**

- Di `crates/linux-host/src/debug/mod.rs`:
  - `static DEBUG_INFO_ENABLED: AtomicBool = AtomicBool::new(false);`
  - `#[inline] pub fn is_enabled() -> bool` (`Ordering::Relaxed`) & `pub fn set_enabled(enabled: bool)` (`Ordering::Release`).
  - `pub fn parse_debug_info_env(value: &[u8]) -> bool { value == b"1" }`.
  - `#[cold] #[inline(never)] pub fn emit_bytes(bytes: &[u8])`: bila `is_enabled()` dan `!bytes.is_empty()`, tulis ke `FileDescriptor::STANDARD_ERROR`.
  - `#[cold] #[inline(never)] pub fn emit_fatal_bytes(bytes: &[u8])`: selalu tulis ke `FileDescriptor::STANDARD_ERROR` (khusus crash/trap fatal).
  - `#[cold] #[inline(never)] pub fn emit_fmt(args: core::fmt::Arguments<'_>)`: bila `is_enabled()`, format ke `SmallVec<[u8; 256]>` stack writer lalu tulis ke `FileDescriptor::STANDARD_ERROR`.
  - `macro_rules! debug_emit { ($($arg:tt)*) => { if $crate::debug::is_enabled() { $crate::debug::emit_fmt(format_args!($($arg)*)); } }; }`.
  - `#[cfg(test)] pub(crate) fn with_debug_flag_for_test<R>(enabled: bool, f: impl FnOnce() -> R) -> R` memakai `FutexLock<()>` + RAII struct `DebugFlagRestore(bool)` agar selalu memulihkan nilai semula meski panic.
- Di `crates/linux-host/src/debug/stub_log.rs`:
  - Pindahkan `StubReturnKind`, `log_traced_stub_once`, `define_traced_stub!` dari `runtime/traced_stub.rs`.
  - Tambah `pub fn log_traced_stub_once_with_enabled(debug_enabled: bool, trace_matches: bool, dll: &str, symbol: &str, return_value: u64, seen: &AtomicBool) -> bool`: langsung `return false` tanpa `seen.swap(...)` bila `!debug_enabled && !trace_matches`.
  - `log_traced_stub_once` mendelegasikan ke `log_traced_stub_once_with_enabled(crate::debug::is_enabled(), crate::win32::kernel32::trace_matches_module(dll), ...)`.
  - Perbarui ekspansi makro `define_traced_stub!` ke `$crate::debug::stub_log::*`, hapus `runtime/traced_stub.rs`, dan perbarui seluruh `use ...::runtime::traced_stub` di `linux-host` dan `wayland-runner` ke `...::debug::stub_log`.
  - Perbarui unit test lama `traced_stub_first_call_flag_and_return_values_behave_deterministically` agar membungkus panggilan `log_traced_stub_once` dengan `with_debug_flag_for_test(true, ...)`.
- Di `crates/linux-host/src/debug/call_ring.rs`:
  - Pindahkan `ApiCallRecord`, `CALL_RING_CAPACITY` (32), `CALL_RING_LIB_MAX`, `CALL_RING_NAME_MAX`, `CallRing::{new, record, format_into, dump_to_stderr}` beserta helper `ring_push_bytes`/`ring_push_hex_u64` dari `runtime/thread/context.rs` (dan `runtime/thread/tls_fls.rs` bila berada di sana).
  - Ganti field `call_ring` & `call_ring_seq` di `ThreadContext` (`runtime/thread/context.rs`) menjadi satu field `call_ring: crate::debug::call_ring::CallRing`, dan delegasikan `record_api_call`, `format_call_ring_into`, `dump_call_ring_to_stderr`.

- [ ] **Step 4: Jalankan test & clippy untuk memverifikasi GREEN**

Run: `cargo test -p linux-host debug && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS penuh, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/debug/ crates/linux-host/src/lib.rs crates/linux-host/src/runtime/ crates/linux-host/src/win32/ crates/wayland-runner/src/win32/
git commit -m "refactor(debug): create linux-host::debug core, stub_log, and call_ring modules"
```

---

### Task 2: Pemisahan `debug/trace.rs` (dari `runtime/state.rs`) & `debug/crash.rs` + `debug/crash_format.rs` (dari `platform/crash_handler.rs` & `kernel32/common.rs`)

**Files:**
- Create: `crates/linux-host/src/debug/trace.rs`
- Create: `crates/linux-host/src/debug/crash.rs`
- Create: `crates/linux-host/src/debug/crash_format.rs`
- Delete: `crates/linux-host/src/platform/crash_handler.rs`
- Modify: `crates/linux-host/src/debug/mod.rs`
- Modify: `crates/linux-host/src/lib.rs:18-19,50-55`
- Modify: `crates/linux-host/src/runtime/state.rs:905-1090`
- Modify: `crates/linux-host/src/platform/mod.rs:1-13`
- Modify: `crates/linux-host/src/win32/kernel32/common.rs:505-575`
- Modify: pemanggil `crash_handler` (`platform/nt_syscall_trap.rs:7`, `runtime/image_loader.rs:14,287`, `runtime/module_loader/imports.rs:274`, `runtime/thread/{bootstrap.rs:184,261, context.rs:37,434,573, suspend.rs:10, tests_context.rs:648}`, `win32/kernel32/seh.rs:852`).

**Interfaces:**
- Consumes: `crate::debug::{is_enabled, emit_bytes, emit_fatal_bytes, with_debug_flag_for_test}` (Task 1), `windows_runtime::core::{diagnostics::format_symbol_call, trace_filter::{LoaderTraceMode, TraceFilter}}`.
- Produces:
  - `linux_host::debug::trace::{install_loader_trace_mode, loader_trace_enabled, install_trace_filter, trace_matches_module, emit_load_miss, emit_proc_miss, trace_named_call, trace_hot_call, trace_call}` (tetap di-re-export lewat `linux_host::trace_named_call` dan `win32::kernel32` untuk kompatibilitas pemanggil).
  - `linux_host::debug::crash::{CrashAltStackGuard, MAX_CRASH_MODULES, install_current_thread_sigaltstack, install_crash_signal_handlers, publish_module_snapshot, clear_module_snapshots, main_alt_stack_bounds, format_fault_location}` (re-export `CrashAltStackGuard`, `install_current_thread_sigaltstack` di root `linux_host`).
  - `linux_host::debug::crash_format::{dump_exit_process_diagnostics(exit_code: u32, sp: u64, stack_limit: u64, stack_base: u64)}` (dipanggil hanya bila `crate::debug::is_enabled()`).

- [ ] **Step 1: Tulis unit test RED untuk gate `trace_named_call` & `loader_trace_enabled`**

Tambahkan di `crates/linux-host/src/debug/trace.rs` (atau `debug/mod.rs` tests):

```rust
#[test]
fn debug_disabled_skips_call_ring_recording_in_trace_named_call() {
    with_debug_flag_for_test(false, || {
        install_trace_filter(&TraceFilter::Disabled);
        assert!(!should_record_call_ring());
        assert!(!should_emit_call_line("kernel32.dll"));
    });
}

#[test]
fn debug_enabled_records_call_ring_without_emitting_call_lines_unless_filtered() {
    with_debug_flag_for_test(true, || {
        install_trace_filter(&TraceFilter::Disabled);
        assert!(should_record_call_ring());
        assert!(!should_emit_call_line("kernel32.dll"));
        assert!(loader_trace_enabled());
    });
}

#[test]
fn loader_trace_flag_does_not_enable_general_debug_emit() {
    with_debug_flag_for_test(false, || {
        install_loader_trace_mode(LoaderTraceMode::MissesOnly);
        assert!(loader_trace_enabled());
        assert!(!crate::debug::is_enabled());
        install_loader_trace_mode(LoaderTraceMode::Disabled);
    });
}
```

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host debug::`
Expected: FAIL (`should_record_call_ring` / `debug::trace` belum ada).

- [ ] **Step 3: Pindahkan `trace.rs` dan pecah `crash_handler.rs` → `debug/crash.rs` + `debug/crash_format.rs`**

- Buat `crates/linux-host/src/debug/trace.rs`:
  - Pindahkan baris ~909–1085 dari `runtime/state.rs` (`TRACE_ALL`, `TRACE_ENABLED`, `LOADER_TRACE_ENABLED`, `TRACE_MODULE_CSV*`, `install_*`, `emit_load_miss`, `emit_proc_miss`, `trace_named_call`, `trace_hot_call`, `trace_call`).
  - Implementasikan `#[inline] pub(crate) fn should_record_call_ring() -> bool { crate::debug::is_enabled() || TRACE_ENABLED.load(Ordering::Relaxed) }` dan `#[inline] pub(crate) fn should_emit_call_line(library: &str) -> bool { TRACE_ENABLED.load(Ordering::Relaxed) && trace_filter_matches_library(library) }`.
  - Di `trace_named_call`: cek `if !should_record_call_ring() { return; }` **sebelum** memanggil `with_current_thread(|ctx| ctx.record_api_call(...))`, lalu cek `if !should_emit_call_line(library) { return; }` sebelum memformat dan menulis `[CALL]` ke `stderr`!
  - `loader_trace_enabled()` mengembalikan `crate::debug::is_enabled() || LOADER_TRACE_ENABLED.load(Ordering::Relaxed)`.
  - Pastikan `runtime/state.rs` menyusut di bawah 1.000 baris!
- Buat `crates/linux-host/src/debug/crash.rs` & `crates/linux-host/src/debug/crash_format.rs`:
  - Pecah `platform/crash_handler.rs` (987 baris) secara rapi:
    - `crash.rs` (<= 600 baris): `CrashModuleSlot`, `CRASH_MODULES`, `publish_module_snapshot`, `clear_module_snapshots`, `CrashAltStackGuard`, `install_current_thread_sigaltstack`, `main_alt_stack_bounds`, `install_crash_signal_handlers`, dan handler sinyal fatal (`sys_write` melalui `emit_fatal_bytes`, tetap 100% async-signal-safe tanpa lock/heap!).
    - `crash_format.rs` (<= 600 baris): `format_fault_location`, formatting register/ucontext/backtrace async-signal-safe, dan `dump_exit_process_diagnostics` (pindahan stack-walk `ExitProcess` dari `kernel32/common.rs:518-568`, menggunakan `crate::debug::emit_bytes` dan hanya dipanggil bila `crate::debug::is_enabled()`).
  - Hapus `platform/crash_handler.rs`, hapus `pub mod crash_handler;` dari `platform/mod.rs`, perbarui seluruh import internal & re-export `lib.rs` ke `crate::debug::crash`.
  - Hapus `pub(crate) fn is_loader_trace_enabled()` dari `kernel32/common.rs` (atau jadikan alias sempit hanya untuk pemanggil `[LOAD-MISS]`/`[PROC-MISS]` sebelum Task 3 membersihkan sisanya).

- [ ] **Step 4: Jalankan test, cek batas ukuran file, dan clippy**

Run: `wc -l crates/linux-host/src/runtime/state.rs crates/linux-host/src/debug/*.rs && cargo test -p linux-host && cargo clippy --workspace --all-targets -- -D warnings`
Expected: `state.rs` <= 1.000 baris, setiap file di `debug/` <= 600 baris, semua test `linux-host` PASS, 0 clippy warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/
git commit -m "refactor(debug): extract trace, crash, and crash_format into linux-host::debug"
```

---

### Task 3: Migrasi Seluruh Emitter Diagnostik & Fatal di `crates/linux-host` (0 Kebocoran `stderr`)

**Files:**
- Modify: `crates/linux-host/src/win32/kernel32/ext_path.rs:50-65` (`OutputDebugStringA/W`)
- Modify: `crates/linux-host/src/win32/ntdll/sync_io.rs:35-76` (`__wine_dbg_output`, hapus `DS_WINE_DBG` & `DXVK_LOG_LEVEL`)
- Modify: `crates/linux-host/src/win32/kernel32/module_fls.rs:15-52,225-245` (hapus alamat lab hardcoded `0x2000b0000` dkk.)
- Modify: `crates/linux-host/src/win32/ntoskrnl/mod.rs:428-435` (`log_drv` → `crate::debug::emit_fmt`)
- Modify (non-fatal → `debug_emit!` / `crate::debug::is_enabled()`):
  - `crates/linux-host/src/win32/kernel32/stubs_actctx.rs:50-56` (`[ACTCTX]`, hapus `FileDescriptor::from_raw(2)`)
  - `crates/linux-host/src/win32/kernel32/resources.rs:133-168` (`[RES-DLG]`, hapus `FileDescriptor::from_raw(2)`)
  - `crates/linux-host/src/win32/kernel32/{ext_mapping.rs:280-288, time_file.rs:318-329,395-403, ext_process.rs:94-118, ext_types.rs:815-844, sync.rs:222-235,289-301, seh_hw.rs:61-104}`
  - `crates/linux-host/src/win32/misc/os_support.rs:275-288` (`[VER]`)
  - `crates/linux-host/src/runtime/image_loader.rs:791-805` (`[DRV]`)
  - `crates/linux-host/src/platform/nt_syscall_trap.rs:148-158` (`[NT-SYSCALL-MISS]`)
  - `crates/linux-host/src/win32/advapi32/scm.rs:38-44,139-143` (`[SCM]`/`[DEVIO]` & `dump_call_ring_to_stderr`)
  - `crates/linux-host/src/ipc/shared_sync.rs:180-195,246-286,455-469` (`[SYNC]`)
  - `crates/linux-host/src/win32/ntdll/{file_section.rs:105-154, mod.rs:257-268, process_info.rs:450-470}` (hapus `FileDescriptor::from_raw(2)` di `ntdll/mod.rs:265`)
  - `crates/linux-host/src/win32/msvcrt/stdio_str_ext.rs:230-248` (`_wassert`)
- Modify (fatal exit → `crate::debug::emit_fatal_bytes`, jaga `memory_io.rs <= 1.000` baris):
  - `crates/linux-host/src/win32/kernel32/seh.rs:850-870` (`[UNHANDLED]`)
  - `crates/linux-host/src/win32/msvcrt/memory_io.rs:389-406,491-508` (`[ABORT]` `abort()`/`_amsg_exit()`)

**Interfaces:**
- Consumes: `crate::debug::{is_enabled, emit_bytes, emit_fatal_bytes, emit_fmt, with_debug_flag_for_test}` dan `crate::debug_emit!` (Task 1 & 2).
- Produces: Nol penulisan `stderr` non-fatal di luar `crates/linux-host/src/debug/` (kecuali `console_output_fd` / `STANDARD_IOB` / `WriteFile` console guest yang sah).

- [ ] **Step 1: Tulis unit test RED untuk `OutputDebugStringA/W` & `__wine_dbg_output`**

Tambahkan di `crates/linux-host/src/win32/kernel32/tests/ext_io.rs` (di dalam modul `kernel32`, mengakses `super::ext_path::*`) dan `#[cfg(test)] mod tests` di `crates/linux-host/src/win32/ntdll/sync_io.rs`:

```rust
// di crates/linux-host/src/win32/kernel32/tests/ext_io.rs
#[test]
fn debug_output_debug_string_is_noop_when_disabled() {
    crate::debug::with_debug_flag_for_test(false, || {
        // Tidak boleh membaca atau panik bahkan pada pointer sentinel non-null tak-terpetakan saat disabled.
        let bogus_a = core::ptr::with_exposed_provenance::<u8>(0x1000);
        let bogus_w = core::ptr::with_exposed_provenance::<u16>(0x1000);
        super::super::ext_path::k32_output_debug_string_a(bogus_a);
        super::super::ext_path::k32_output_debug_string_w(bogus_w);
    });
}

// di crates/linux-host/src/win32/ntdll/sync_io.rs
#[test]
fn debug_wine_dbg_output_gates_strictly_on_debug_info_flag() {
    crate::debug::with_debug_flag_for_test(false, || {
        assert_eq!(ntdll_wine_dbg_output(c"hello\n".as_ptr().cast()), 0);
    });
    crate::debug::with_debug_flag_for_test(true, || {
        assert_eq!(ntdll_wine_dbg_output(c"hello\n".as_ptr().cast()), 6);
    });
}
```

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host debug_output_debug_string_is_noop_when_disabled` dan `cargo test -p linux-host debug_wine_dbg_output_gates_strictly_on_debug_info_flag`
Expected: FAIL (`k32_output_debug_string_a` masih mencoba membaca `bogus_a`, `ntdll_wine_dbg_output` masih membaca `DXVK_LOG_LEVEL`/`DS_WINE_DBG`).

- [ ] **Step 3: Migrasikan seluruh emitter di `crates/linux-host`**

- Di `kernel32/ext_path.rs`: tambahkan `if !crate::debug::is_enabled() { return; }` pada baris pertama `k32_output_debug_string_a` dan `k32_output_debug_string_w`, lalu tulis via `crate::debug::emit_bytes(&bytes)`.
- Di `ntdll/sync_io.rs`: hapus `static ENABLED` dan pengecekan `DXVK_LOG_LEVEL`/`DS_WINE_DBG`; cek langsung `if !crate::debug::is_enabled() || msg.is_null() { return 0; }`, lalu tulis via `crate::debug::emit_bytes(bytes)`.
- Di `kernel32/module_fls.rs:230`: hapus `module == 0x2000b0000 || module == 0x207810000 || module == 0x207820000`; ganti dengan `crate::debug_emit!("[GPA] mod=0x{module:x} {lookup:?} -> 0x{:x}\n", va.as_u64());`.
- Di `win32/ntoskrnl/mod.rs:430`: ubah `fn log_drv(args: core::fmt::Arguments<'_>) { crate::debug::emit_fmt(args); }`.
- Ganti seluruh 18+ titik `sys_write(STANDARD_ERROR, ...)` & `sys_write(FileDescriptor::from_raw(2), ...)` diagnostik non-fatal (daftar di **Files**) dengan `crate::debug_emit!(...)` atau `if crate::debug::is_enabled() { ... crate::debug::emit_bytes(...); }`, dan ganti seluruh pengecekan `is_loader_trace_enabled()` pada 16 titik non-loader menjadi `crate::debug::is_enabled()`.
- Di `kernel32/seh.rs:861` (`[UNHANDLED]`) dan `msvcrt/memory_io.rs:390-405,492-506` (`[ABORT]`): selalu cetak pesan fatal lewat `crate::debug::emit_fatal_bytes(...)` (hapus gate `is_loader_trace_enabled()` pada `[ABORT]` agar crash fatal selalu mencetak alasan keluar), dan biarkan `dump_call_ring_to_stderr()` aman 0 byte ketika `call_ring` kosong saat `DEBUG_INFO` OFF. Verifikasi `wc -l crates/linux-host/src/win32/msvcrt/memory_io.rs <= 1000`.
- Di `advapi32/scm.rs:140`: bungkus `dump_call_ring_to_stderr()` dengan `if crate::debug::is_enabled()`.

- [ ] **Step 4: Jalankan test, audit grep `linux-host`, dan clippy**

Run: `wc -l crates/linux-host/src/win32/msvcrt/memory_io.rs && cargo test -p linux-host && cargo clippy -p linux-host --all-targets -- -D warnings`
Expected: `memory_io.rs <= 1000`, semua test `linux-host` PASS, 0 warnings, dan `grep -rn 'FileDescriptor::from_raw(2)\|DS_WINE_DBG' crates/linux-host/src/` menghasilkan 0 baris.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/
git commit -m "feat(linux-host): gate all debug emitters behind DEBUG_INFO=1 and route fatal crashes via emit_fatal_bytes"
```

---

### Task 4: `crates/wayland-runner/src/debug.rs`, Pre-Thread Init, Sidecar Mute, & Migrasi `eprintln!` di `wayland-runner`

**Files:**
- Create: `crates/wayland-runner/src/debug.rs`
- Modify: `crates/wayland-runner/src/main.rs:1-30,220-245,400-415`
- Modify: `crates/wayland-runner/src/backend/vulkan/bridge.rs:510-520,573-580,676-683,768-775,805-812`
- Modify: `crates/wayland-runner/src/win32/ole/wasapi.rs:833-840`
- Modify: `crates/wayland-runner/src/win32/winhttp/{request.rs:145-165,195-248,325-332,379-388, session.rs:77-116, transport.rs:678-690}`
- Modify: `crates/wayland-runner/src/win32/user32/{clipboard_timer.rs:200-222, controls.rs:758-765, input_cursor.rs:210-220, state.rs:880-920, window.rs:369-376}`

**Interfaces:**
- Consumes: `linux_host::debug::{is_enabled, set_enabled, parse_debug_info_env}`, `linux_host::win32::kernel32::set_env_value`.
- Produces:
  - `crate::debug::init_from_env() -> bool` (wajib dipanggil di `main.rs` secara ketat single-thread **sebelum** `PeerServerGuard::start` atau init Wayland/Vulkan/PipeWire/guest thread).
  - `crate::debug::resolve_sidecar_log_env(debug_enabled: bool, existing_dxvk: Option<&str>, existing_vkd3d: Option<&str>, existing_vkd3d_shader: Option<&str>) -> [(&'static str, Option<&'static str>); 3]` (fungsi pure deterministik untuk test).
  - `crate::debug::is_enabled() -> bool`
  - `crate::debug::emit_line(args: std::fmt::Arguments<'_>)` (`#[cold] #[inline(never)]`)
  - `crate::debug_log!(...)` (macro memeriksa `if $crate::debug::is_enabled()` sebelum `format_args!`).

- [ ] **Step 1: Tulis unit test RED untuk `wayland-runner/src/debug.rs` dan decoupling `loader_trace`**

Tambahkan di `crates/wayland-runner/src/debug.rs` (`#[cfg(test)] mod tests`):

```rust
#[test]
fn debug_parse_wayland_env_accepts_only_literal_one() {
    assert!(parse_env_flag(Some("1")));
    assert!(!parse_env_flag(None));
    assert!(!parse_env_flag(Some("")));
    assert!(!parse_env_flag(Some("0")));
    assert!(!parse_env_flag(Some("true")));
    assert!(!parse_env_flag(Some("1 ")));
}

#[test]
fn debug_sidecar_env_mutes_dxvk_and_vkd3d_when_disabled() {
    let vars = resolve_sidecar_log_env(false, None, None, None);
    assert_eq!(vars, [
        ("DXVK_LOG_LEVEL", Some("none")),
        ("VKD3D_DEBUG", Some("none")),
        ("VKD3D_SHADER_DEBUG", Some("none")),
    ]);
}

#[test]
fn debug_sidecar_env_preserves_explicit_user_overrides() {
    let vars = resolve_sidecar_log_env(false, Some("warn"), None, Some("info"));
    assert_eq!(vars, [
        ("DXVK_LOG_LEVEL", None),
        ("VKD3D_DEBUG", Some("none")),
        ("VKD3D_SHADER_DEBUG", None),
    ]);
}

#[test]
fn debug_sidecar_env_enables_info_and_warn_when_debug_info_enabled() {
    let vars = resolve_sidecar_log_env(true, None, None, None);
    assert_eq!(vars, [
        ("DXVK_LOG_LEVEL", Some("info")),
        ("VKD3D_DEBUG", Some("warn")),
        ("VKD3D_SHADER_DEBUG", None),
    ]);
}

#[test]
fn wayland_cli_trace_symbols_does_not_enable_loader_trace() {
    assert_eq!(resolve_loader_trace_mode(false), linux_host::LoaderTraceMode::Disabled);
    assert_eq!(resolve_loader_trace_mode(true), linux_host::LoaderTraceMode::MissesOnly);
}
```

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner debug::tests -- --test-threads=1`
Expected: FAIL (modul `debug` belum dibuat).

- [ ] **Step 3: Implementasikan `crates/wayland-runner/src/debug.rs` dan migrasikan seluruh `eprintln!` di `wayland-runner`**

- Di `crates/wayland-runner/src/debug.rs`:
  - `pub(crate) fn parse_env_flag(val: Option<&str>) -> bool` mendelegasikan ke `linux_host::debug::parse_debug_info_env`.
  - `pub(crate) fn resolve_sidecar_log_env(...)` mengikuti tabel §4.2 spec.
  - `pub(crate) fn init_from_env() -> bool`: baca `DEBUG_INFO`, panggil `linux_host::debug::set_enabled(enabled)`, lalu untuk setiap `(key, Some(val))` dari `resolve_sidecar_log_env(...)`, set pada `linux_host::win32::kernel32::set_env_value` **dan** `unsafe { std::env::set_var(key, val) }` (dengan komentar `// SAFETY:` menegaskan eksekusi single-thread sebelum thread lain dimulai).
  - `#[inline] pub(crate) fn is_enabled() -> bool { linux_host::debug::is_enabled() }`, `#[cold] #[inline(never)] pub(crate) fn emit_line(args: std::fmt::Arguments<'_>)`, dan `macro_rules! debug_log!`.
- Di `crates/wayland-runner/src/main.rs`:
  - Deklarasikan `#[macro_use] mod debug;` (atau ekspor makro `debug_log!`).
  - Panggil `let _debug_enabled = debug::init_from_env();` di awal `run()` secara ketat **sebelum** `PeerServerGuard::start(...)` atau init backend apa pun.
  - Pisahkan `loader_trace` di baris ~235 menjadi `debug::resolve_loader_trace_mode(trace_loader)` (bukan `trace_loader || trace_symbols`!).
  - Ganti `eprintln!("[IPC] warning: ...")` baris 408 → `debug_log!("[IPC] warning: ...")`. Biarkan fatal CLI error di baris 585–587 (`fn main()`) tetap mencetak ke `stderr`.
- Migrasikan seluruh `eprintln!` debug dan hapus `WIN64_TRACE`, `WIN64_TRACE_HTTP`, `DS_ULW_LOG`:
  - `backend/vulkan/bridge.rs:511,576,679,771,808` → `debug_log!` (`[VISUAL]`, `[GPU]`, `[vulkan-1]`).
  - `win32/ole/wasapi.rs:836` → `debug_log!("[AUDIO] WASAPI backend={:?}", sink.mode())`.
  - `win32/winhttp/transport.rs:682` → ganti `trace_http_enabled()` menjadi `crate::debug::is_enabled()` (hapus `static ENABLED: OnceLock<bool>` dan `WIN64_TRACE_HTTP`); ganti seluruh `eprintln!` di `winhttp/{request,session}.rs` → `debug_log!`.
  - `win32/user32/{clipboard_timer.rs:204,218, controls.rs:760-761, input_cursor.rs:212-213, state.rs:882-916, window.rs:372}` → ganti seluruh `eprintln!` & cek `WIN64_TRACE`/`DS_ULW_LOG` menjadi `debug_log!`.

- [ ] **Step 4: Jalankan test & clippy `wayland-runner`**

Run: `cargo test -p wayland-runner -- --test-threads=1 && cargo clippy -p wayland-runner --all-targets -- -D warnings`
Expected: PASS penuh, 0 warnings, dan `grep -rn 'WIN64_TRACE\|DS_ULW_LOG' crates/wayland-runner/src/` = 0 baris.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/
git commit -m "feat(wayland-runner): add DEBUG_INFO=1 module, mute DXVK/vkd3d by default, and migrate all debug eprintln!"
```

---

### Task 5: Ekstraksi `envp` & Dukungan `DEBUG_INFO=1` di `crates/executable-runner/src/main.rs`

**Files:**
- Modify: `crates/linux-host/src/debug/mod.rs` (tambah `env_entries_enable_debug` + unit test karena `executable-runner` binary menyetel `test = false`)
- Modify: `crates/executable-runner/src/main.rs:170-210,350-365`
- Test: `crates/executable-runner/tests/e2e_cli_inspect.rs`

**Interfaces:**
- Consumes: `linux_host::debug::{parse_debug_info_env, env_entries_enable_debug, set_enabled}` (Task 1).
- Produces: `_start()` meneruskan `(argc, argv, envp)` ke `runner_main(argc: usize, argv: *const *const u8, envp: *const *const u8) -> !`, menyalakan `linux_host::debug::set_enabled(true)` bila `DEBUG_INFO=1` ada di `envp`.

- [ ] **Step 1: Tulis unit test RED di `linux-host/src/debug/mod.rs` & E2E test RED di `crates/executable-runner/tests/e2e_cli_inspect.rs`**

Di `crates/linux-host/src/debug/mod.rs` (`#[cfg(test)] mod tests`), tambahkan:
```rust
#[test]
fn executable_runner_envp_parser_handles_empty_missing_and_debug_info_one() {
    assert!(!env_entries_enable_debug(&[]));
    assert!(!env_entries_enable_debug(&[b"PATH=/usr/bin", b"DEBUG_INFO=0"]));
    assert!(!env_entries_enable_debug(&[b"DEBUG_INFO=true\0"]));
    assert!(env_entries_enable_debug(&[b"FOO=bar\0", b"DEBUG_INFO=1\0"]));
}
```
Dan di `crates/executable-runner/tests/e2e_cli_inspect.rs`, tambahkan test E2E untuk memverifikasi `win64-runner` dapat berjalan bersih dengan dan tanpa `DEBUG_INFO=1` (termasuk memeriksa alignment stack `_start()` tidak crash saat membaca `envp`):

```rust
#[test]
fn executable_runner_respects_debug_info_env_without_breaking_quiet_default() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/windows-hello/build/hello_minimal.exe");
    if !fixture.is_file() {
        return;
    }
    let quiet = Command::new(runner_binary())
        .env_remove("DEBUG_INFO")
        .args(["run"])
        .arg(&fixture)
        .output()
        .unwrap_or_else(|e| panic!("failed quiet run: {e}"));
    assert_eq!(quiet.status.code(), Some(0));
    assert!(quiet.stderr.is_empty(), "expected 0 stderr, got: {}", String::from_utf8_lossy(&quiet.stderr));

    let dbg_on = Command::new(runner_binary())
        .env("DEBUG_INFO", "1")
        .args(["run"])
        .arg(&fixture)
        .output()
        .unwrap_or_else(|e| panic!("failed DEBUG_INFO=1 run: {e}"));
    assert_eq!(dbg_on.status.code(), Some(0));
}
```

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host executable_runner_envp_parser_handles_empty_missing_and_debug_info_one`
Expected: FAIL (`env_entries_enable_debug` belum ada).

- [ ] **Step 3: Implementasikan `env_entries_enable_debug` + ekstraksi `envp` di `_start()` dan `runner_main`**

- Di `crates/linux-host/src/debug/mod.rs`: tambahkan `pub fn env_entries_enable_debug(entries: &[&[u8]]) -> bool` yang men-strip trailing `\0` bila ada, mengecek `strip_prefix(b"DEBUG_INFO=")`, lalu memanggil `parse_debug_info_env`.
- Di `crates/executable-runner/src/main.rs`:
  - Perbarui `_start()` (baris 351–358) menghitung `envp` **sebelum** `and rsp, -16`:
    ```rust
    core::arch::naked_asm!(
        "mov rdi, [rsp]",
        "lea rsi, [rsp + 8]",
        "lea rdx, [rsp + rdi * 8 + 16]",
        "and rsp, -16",
        "call {entry}",
        "ud2",
        entry = sym runner_main,
    );
    ```
  - Perbarui `extern "C" fn runner_main(argc: usize, argv: *const *const u8, envp: *const *const u8) -> !`: bila `!envp.is_null()`, iterasi maksimal 4096 entri sampai sentinel null, cek entri lewat `linux_host::debug::env_entries_enable_debug(&[slice])`, dan panggil `linux_host::debug::set_enabled(true)` sebelum `load_and_run_executable_with_options`.

- [ ] **Step 4: Jalankan test & clippy `linux-host` + `executable-runner`**

Run: `cargo test -p linux-host executable_runner_envp_parser && cargo test -p executable-runner --test e2e_cli_inspect && cargo clippy -p executable-runner --all-targets -- -D warnings`
Expected: PASS penuh, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/debug/mod.rs crates/executable-runner/src/ crates/executable-runner/tests/e2e_cli_inspect.rs
git commit -m "feat(executable-runner): pass envp from _start and honor DEBUG_INFO=1"
```

---

### Task 6: Pembaruan Test E2E Dua-Mode (`e2e_process_ipc_net.rs`), Dokumentasi `AGENTS.md` §10, & Audit Statis 0-Kebocoran

**Files:**
- Modify: `crates/executable-runner/tests/e2e_process_ipc_net.rs:1-46,230-263`
- Modify: `AGENTS.md` (§10 peta direktori kanonik: tambahkan `debug/` pada `linux-host` dan `debug.rs` pada `wayland-runner`)

**Interfaces:**
- Consumes: `target/release/dolphin-shadow` dengan perilaku Wave 1 (Task 1–5).
- Produces: Test E2E dua-mode (memverifikasi quiet default 0 debug + pewarisan `DEBUG_INFO=1` ke child process) serta peta direktori `AGENTS.md` yang sinkron.

- [ ] **Step 1: Perbarui 2 test E2E di `crates/executable-runner/tests/e2e_process_ipc_net.rs` menjadi dua-mode**

- Di `prefix_parent_and_child_process_fixture_passes_e2e`:
  1. **Mode default (`.env_remove("DEBUG_INFO")`):** assert `exit == 0`, `stdout.contains("PASS: wave3a-complete")`, **`!stderr.contains("[STUB]")`** (0 baris debug stub), serta verifikasi direktori prefix `Fonts` & `dxvk_cache`.
  2. **Mode opt-in (`.env("DEBUG_INFO", "1")`):** assert `exit == 0`, `stdout.contains("PASS: wave3a-complete")`, dan **`stderr.matches("[STUB] wldap32.dll!#14").count() == 1`** (sekaligus membuktikan child process mewarisi `DEBUG_INFO=1` tanpa crash).
- Di `seh_scm_and_device_io_passes_e2e`:
  1. **Mode default (`.env_remove("DEBUG_INFO")`):** assert `exit == 0`, `SEH_CAUGHT=1`, `UNWIND_CLEANUP=1`, `PASS: wave4b-complete`, dan **`!stderr.contains("[SCM]") && !stderr.contains("[DEVIO]")`**.
  2. **Mode opt-in (`.env("DEBUG_INFO", "1")`):** assert `exit == 0`, marker `stdout` sama, dan **`stderr.contains("[SCM]") && stderr.contains("Wave4BProbe") && stderr.contains("[DEVIO]")`**.

- [ ] **Step 2: Sinkronkan `AGENTS.md` §10**

Tambahkan `debug/` pada daftar `crates/linux-host/src/` dan `debug.rs` pada daftar `crates/wayland-runner/src/` di `AGENTS.md` §10.

- [ ] **Step 3: Jalankan audit statis 0-kebocoran `stderr` di seluruh kode produksi**

Run:
```bash
grep -rnE 'eprintln!|eprint!|STANDARD_ERROR|FileDescriptor::from_raw\(2\)|WIN64_TRACE|DS_ULW_LOG|DS_WINE_DBG' crates/ --include='*.rs' \
  | grep -v '/tests/' | grep -v 'tests\.rs:' | grep -v 'tests_' | grep -v 'build\.rs:'
```
Expected: Hanya menyisakan:
- `crates/linux-host/src/debug/*` (rumah resmi debug & crash handler),
- `crates/wayland-runner/src/debug.rs` (rumah resmi debug `wayland-runner`),
- `crates/wayland-runner/src/main.rs:585,587` (fatal CLI error),
- `crates/executable-runner/src/main.rs` (`write_stderr` fatal CLI/host error),
- `crates/linux-host/src/runtime/state.rs` (`console_output_fd`/`writable_fd` — mapping `STD_ERROR_HANDLE` console guest),
- `crates/linux-host/src/win32/msvcrt/memory_io.rs:456` (`lookup_open_crt_fd_any` — mapping `stderr` CRT guest),
- `crates/linux-host/src/win32/kernel32/common.rs:288,291` (trap fatal `[MISSING]` exit 127 — idealnya ikut melalui `crate::debug::emit_fatal_bytes`!),
- **0** kemunculan `WIN64_TRACE`, `DS_ULW_LOG`, `DS_WINE_DBG`, `FileDescriptor::from_raw(2)`, atau `eprintln!` liar!

- [ ] **Step 4: Commit**

```bash
git add crates/executable-runner/tests/e2e_process_ipc_net.rs AGENTS.md
git commit -m "test(e2e): verify quiet default and DEBUG_INFO=1 dual-mode output and sync AGENTS.md"
```

---

### Task 7: Verifikasi Akhir Menyeluruh (Clippy, Miri, Full Tests, & Live Game 0-Byte `stderr`)

**Files:**
- Tidak ada edit kode (hanya verifikasi & perbaikan cepat jika ada temuan).

- [ ] **Step 1: Gerbang Lint & Miri Wajib `AGENTS.md`**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: 0 clippy warnings, seluruh test Miri `portable-executable` & `windows-runtime` PASS.

- [ ] **Step 2: Build Release & Jalankan Seluruh Test Suite Workspace (termasuk E2E Release)**

Run:
```bash
cargo build --release -p wayland-runner
cargo test -p portable-executable -p windows-runtime -p linux-host
cargo test -p executable-runner
cargo test -p wayland-runner -- --test-threads=1
```
Expected: 100% PASS (termasuk kedua test E2E dua-mode di `e2e_process_ipc_net.rs` yang kini benar-benar dieksekusi terhadap `target/release/dolphin-shadow`!).

- [ ] **Step 3: Verifikasi Live `dx12_smoke.exe` (0 Byte `stderr` Default vs `DEBUG_INFO=1`)**

Run (dengan env Wayland aktif & `< /dev/null`):
```bash
env -u DEBUG_INFO WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
  target/release/dolphin-shadow run fixtures/dx12-smoke/build/dx12_smoke.exe \
  </dev/null >/tmp/w1_smoke_out.txt 2>/tmp/w1_smoke_err.txt
wc -c /tmp/w1_smoke_err.txt && cat /tmp/w1_smoke_out.txt
```
Expected: `/tmp/w1_smoke_out.txt` berisi `PASS: dx12-smoke-present`, dan `/tmp/w1_smoke_err.txt` tepat **0 byte**!

Lalu uji dengan `DEBUG_INFO=1`:
```bash
DEBUG_INFO=1 WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
  target/release/dolphin-shadow run fixtures/dx12-smoke/build/dx12_smoke.exe \
  </dev/null >/tmp/w1_smoke_dbg_out.txt 2>/tmp/w1_smoke_dbg_err.txt
head -n 20 /tmp/w1_smoke_dbg_err.txt
```
Expected: `PASS: dx12-smoke-present` pada `stdout`, dan log diagnostik (`[VISUAL]`/`[STUB]`/vkd3d) muncul di `stderr`.

- [ ] **Step 4: Verifikasi Live Wuthering Waves DX11 (0 Baris Debug Default vs `DEBUG_INFO=1`)**

Jalankan WuWa DX11 singkat memakai prefix bersih sementara (JANGAN menyentuh `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` maupun shader cache, selalu sertakan `DXVK_HUD` saat uji DX11, `< /dev/null`):
- Run 1 tanpa `DEBUG_INFO`: pastikan file log `stderr` tetap **0 byte / 0 baris** selama game berjalan (bandingkan dengan 290.377 baris sebelum Wave 1!).
- Run 2 dengan `DEBUG_INFO=1`: pastikan log `[STUB]`, `[VISUAL]`, `[AUDIO]`, DXVK, dan `OutputDebugString` tampil normal.
- Pastikan 0 proses orphan tersisa pasca penutupan (`pgrep -x dolphin-shadow; pgrep -x exe` kosong).
