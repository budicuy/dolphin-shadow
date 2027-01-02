# Wave 5: Pemisahan Unit Test & Perampingan Ukuran Binary Rilis — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup seluruh kebocoran hook isolasi test ke binary rilis (0 leak), mengekstrak seluruh 54 blok unit test inline `>= 80` baris (8.458 baris) di 4 crate ke file test terpisah tanpa mengubah jumlah test lulus maupun melanggar konvensi `AGENTS.md` §10, serta menambahkan profil distribusi `[profile.dist]` (`lto = "fat"`, `codegen-units = 1`, `debug = false`, `strip = "symbols"`) pada packaging & CI sambil mempertahankan `debug = true` di `[profile.release]`.

**Architecture:** Eksekusi dibagi menjadi 7 task berurutan: (1) penutupan 3 hook isolasi test via `#[cfg(test)]` dan Cargo feature `windows-runtime/test-hooks` khusus `[dev-dependencies]`, (2–5) ekstraksi file test inline `>= 80` baris per crate (`portable-executable`, `windows-runtime`, `linux-host`, `wayland-runner`) dengan invarian jumlah test ketat per commit, (6) profil `[profile.dist]` + pembaruan `scripts/package-release.sh` & `.github/workflows/ci-release.yml`, serta (7) gerbang verifikasi penuh (audit statis, Miri, perbandingan ukuran ELF/tarball, `win64-runner` `--profile dist`, dan live smoke pada `target/dist/dolphin-shadow`).

**Tech Stack:** Rust 2024 (`resolver = "2"`, `-C target-cpu=x86-64-v3`), Cargo profiles (`[profile.release]` + `[profile.dist]`), `cargo clippy`, `cargo +nightly miri test`, `readelf`/`llvm-readelf`, `file`, `strings`, `zstd`, `scripts/package-release.sh`, `.github/workflows/ci-release.yml`.

**Spec:** `docs/superpowers/specs/2027-01-02-test-separation-binary-slim-design.md`

**Working Branch / Worktree:** `.worktrees/wave-5` (`feat/wave-5-test-separation-binary-slim`, bercabang dari `feat/wave-4-modern-x86-64-v3-multigame @ 1cd5bab`).

## Global Constraints

- Header wajib baris 1 pada setiap file `.rs` baru maupun teredit: `// Copyright (c) budicuy by dolphin developer 2026`.
- Lint ketat tanpa pengecualian: zero `#[allow(...)]`, zero `#![allow(...)]`, zero `.unwrap()`, zero `.expect()`, `warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`.
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap `#![no_std]` non-test; `portable-executable` dan `windows-runtime` tetap **0 `unsafe`** dan wajib lulus `cargo +nightly miri test` di bawah `-C target-cpu=x86-64-v3`.
- Konvensi folder `AGENTS.md` §10: **nol** pasangan `<nama>.rs` + `<nama>/` baru; modul folder `<folder>/mod.rs` memakai `<folder>/tests.rs`, sedangkan file sibling `<stem>.rs` memakai `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` di direktori yang sama (tidak boleh membuat file yatim di sub-folder `tests/` dan tidak boleh melebarkan item private menjadi `pub`).
- Batas ukuran file: hard cap `<= 1.000` baris produksi non-test dan `<= 1.200` baris total per file non-generated di `crates/`.
- `[profile.release]` wajib mempertahankan `panic = "abort"` dan `debug = true` (`AGENTS.md` §9 untuk `gdb`/`llvm-symbolizer`/`perf`).
- `[profile.dist]` **tidak** boleh memakai `opt-level = "z"` atau `"s"` (tetap `opt-level = 3` dari `inherits = "release"`).
- Invarian jumlah test: baseline wajib terjaga penuh pada setiap commit (`portable-executable = 22`, `windows-runtime = 119`, `linux-host = 324`, `executable-runner = 37`, `wayland-runner = 226`; total **728** test, 0 hilang/ter-skip).
- Prefix nyata `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` dan shader cache GPU milik user dilarang dihapus; pengujian live memakai `/tmp/wave5_*` lalu dibersihkan.

## Review Focus

1. **Kebocoran feature `windows-runtime/test-hooks` ke build non-test:** Menaruh `features = ["test-hooks"]` di `[dev-dependencies]` `crates/linux-host/Cargo.toml` tidak boleh mengaktifkan fitur tersebut pada `cargo build --release`/`--profile dist` untuk `wayland-runner` maupun `executable-runner` (verifikasi via `cargo tree --edges normal`, audit `strings` pada `target/dist/dolphin-shadow`, dan asersi `gate.reset()` di Miri) — **dipaku di Task 1 & Task 7**.
2. **Test hilang diam-diam saat ekstraksi massal 54 file (8.458 baris):** Lupa mendeklarasikan `mod tests;` atau menjatuhkan satu `#[test]` tidak memicu error kompilasi `cargo test`. Setiap commit ekstraksi wajib membandingkan jumlah test terdaftar & lulus terhadap baseline eksak per crate (`22` / `119` / `324` / `37` / `226`, total `>= 728`) — **dipaku di Task 2–5 & Task 7**.
3. **Visibilitas lintas-modul `pub(crate) mod tests` (`backend/input/xkb.rs`) & integritas file test baru:** `backend/wayland/tests.rs:377` mengimpor `crate::backend::input::xkb::tests::{MINIMAL_US_KEYMAP, write_pipe_fd}`; mengubah `pub(crate) mod tests` menjadi private memutus `wayland::tests`. Selain itu `linux-host/src/win32/kernel32/ext_a.rs` wajib diekstrak ke sibling `ext_a_tests.rs` (bukan ke `kernel32/tests/`), dan seluruh 54 file test baru wajib lulus header copyright & Clippy `-D warnings` — **dipaku di Task 4, Task 5, & Task 7**.
4. **Regresi LLVM `LoopIdiomRecognize` pada `memory_intrinsics.rs` & stabilitas runtime di bawah `[profile.dist]` (`lto = "fat"`, `strip = "symbols"`):** Full cross-crate LTO + `x86-64-v3` dapat mengoptimasi loop `memcpy`/`memset` `-nostdlib` di `executable-runner` menjadi rekursi tak berujung atau mengganggu SEH/signal-handler/thunk Win64 di `wayland-runner`. Wajib membangun dan mengeksekusi `target/dist/win64-runner run fixtures/windows-hello/build/hello_minimal.exe` serta `target/dist/dolphin-shadow` (`doctor`, `dx12_smoke.exe`, dan live smoke WuWa/HSR/ZZZ) — **dipaku di Task 6 & Task 7**.
5. **Kebijakan ganda debuginfo (`[profile.release]` vs `[profile.dist]`) & false-positive section `.debug_gdb_scripts`:** `target/release/dolphin-shadow` wajib tetap menyimpan `.debug_info` (`file` → `with debug_info`), sedangkan `target/dist/dolphin-shadow` wajib memiliki **0** section DWARF (`.debug_info`, `.debug_line`, `.debug_abbrev`, `.debug_str`, `.debug_loc`, `.debug_ranges`, `.debug_aranges`, `.debug_frame`, `.debug_rnglists`, `.debug_loclists`, `.debug_addr`, `.debug_line_str`) dan **0** `.symtab` (tetap hati-hati terhadap section `SHF_ALLOC` 34-byte `.debug_gdb_scripts` bawaan `libstd` saat menulis pola `grep` di `package-release.sh` & CI) — **dipaku di Task 6 & Task 7**.

---

## File Structure Map

| File / Group | Action | Responsibility |
|---|---|---|
| `crates/windows-runtime/Cargo.toml` & `src/net_crypto/net_types.rs` | Modify | Tambah feature `test-hooks = []`, pagari `FirstRequestGate::reset()` dengan `#[cfg(any(test, feature = "test-hooks"))]`, dan uji `gate.reset()` di unit test Miri |
| `crates/linux-host/Cargo.toml`, `src/win32/ws2_32/mod.rs`, `src/debug/crash.rs` | Modify | Aktifkan `windows-runtime/test-hooks` hanya di `[dev-dependencies]`; pagari `reset_first_request_gate_for_test` (`#[cfg(test)] pub(super)`) dan `clear_module_snapshots` (`#[cfg(test)] pub(crate)`) |
| `crates/portable-executable/src/*_tests.rs` (6 file) | Create / Modify | Ekstrak 6 blok test inline `>= 80` baris (1.091 baris) via `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` |
| `crates/windows-runtime/src/**/*_tests.rs` (15 file) | Create / Modify | Ekstrak 15 blok test inline `>= 80` baris (2.322 baris) via `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` |
| `crates/linux-host/src/**/*_tests.rs` (22 file) | Create / Modify | Ekstrak 22 blok test inline `>= 80` baris (3.071 baris) via `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` |
| `crates/wayland-runner/src/{win32/gdiplus/tests.rs, **/*_tests.rs}` (11 file) | Create / Modify | Ekstrak 11 blok test inline `>= 80` baris (1.974 baris): `gdiplus/tests.rs` (`mod tests;`), `xkb_tests.rs` (`pub(crate) mod tests;`), dan 9 `*_tests.rs` |
| `Cargo.toml`, `scripts/package-release.sh`, `.github/workflows/ci-release.yml` | Modify | Tambah `[profile.dist]`, alihkan `package-release.sh` ke `--profile dist` + verifikasi ELF ter-strip, tegakkan kebijakan ganda `release` (`debug_info`) + `dist` (stripped) di CI |

---

### Task 1: Penutupan 3 Hook Isolasi Test (`test-hooks` Feature & `#[cfg(test)]`)

**Files:**
- Modify: `crates/windows-runtime/Cargo.toml`
- Modify: `crates/windows-runtime/src/net_crypto/net_types.rs`
- Modify: `crates/linux-host/Cargo.toml`
- Modify: `crates/linux-host/src/win32/ws2_32/mod.rs`
- Modify: `crates/linux-host/src/debug/crash.rs`

**Interfaces:**
- Consumes: `FirstRequestGate` (`windows_runtime::net_crypto::net_types`), `ws2_32/tests.rs`, `debug/crash_format.rs`
- Produces:
  - Feature non-default `test-hooks = []` pada `windows-runtime` (hanya diaktifkan di `[dev-dependencies]` `linux-host`)
  - `#[cfg(any(test, feature = "test-hooks"))] pub fn FirstRequestGate::reset(&self)`
  - `#[cfg(test)] pub(super) fn reset_first_request_gate_for_test()` di `linux-host::win32::ws2_32`
  - `#[cfg(test)] pub(crate) fn clear_module_snapshots()` di `linux-host::debug::crash`

- [ ] **Step 1: Tambahkan asersi `gate.reset()` (TDD) di `crates/windows-runtime/src/net_crypto/net_types.rs`**

Di akhir test `first_request_gate_ignores_loopback_and_udp_then_blocks_non_loopback_tcp_once`, tambahkan verifikasi siklus reset penuh (sehingga Miri ikut menguji `FirstRequestGate::reset()`):
```rust
        assert!(gate.is_connect_blocked());
        gate.reset();
        assert!(!gate.is_connect_blocked());
        assert!(gate.should_block_connect(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
        assert!(gate.should_block_send(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
```

- [ ] **Step 2: Verifikasi keadaan awal (RED untuk audit kebocoran hook)**

Run:
```bash
rg -n 'pub fn (reset_first_request_gate_for_test|clear_module_snapshots)|pub fn reset\(&self\)' \
  crates/linux-host/src/win32/ws2_32/mod.rs \
  crates/linux-host/src/debug/crash.rs \
  crates/windows-runtime/src/net_crypto/net_types.rs
```
Expected: Ketiga fungsi tampil tanpa pagar `#[cfg(test)]` / `feature = "test-hooks"`.

- [ ] **Step 3: Tutup 3 hook di balik `#[cfg(test)]` dan `windows-runtime/test-hooks` dev-only**

1. `crates/windows-runtime/Cargo.toml`: tambahkan bagian `[features]` dengan `test-hooks = []`.
2. `crates/windows-runtime/src/net_crypto/net_types.rs`: tambahkan `#[cfg(any(test, feature = "test-hooks"))]` tepat di atas `pub fn reset(&self)`.
3. `crates/linux-host/Cargo.toml`: tambahkan `[dev-dependencies]` berisi `windows-runtime = { path = "../windows-runtime", features = ["test-hooks"] }` (pertahankan `[dependencies]` tanpa `test-hooks`).
4. `crates/linux-host/src/win32/ws2_32/mod.rs`: ubah `pub fn reset_first_request_gate_for_test()` menjadi `#[cfg(test)] pub(super) fn reset_first_request_gate_for_test()`.
5. `crates/linux-host/src/debug/crash.rs`: ubah `pub fn clear_module_snapshots()` menjadi `#[cfg(test)] pub(crate) fn clear_module_snapshots()`.

- [ ] **Step 4: Verifikasi GREEN (isolasi feature, Clippy, Miri, & unit test)**

Run:
```bash
cargo tree -p wayland-runner --edges normal -f "{p} {f}" | (! grep 'test-hooks') && \
cargo tree -p executable-runner --edges normal -f "{p} {f}" | (! grep 'test-hooks') && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p windows-runtime -- net_types && \
cargo test -p linux-host --lib -- ws2_32 debug::crash_format
```
Expected: `test-hooks` **tidak muncul** pada normal dependency graph `wayland-runner` maupun `executable-runner`, Clippy 0 warning, Miri `net_types` PASS, dan seluruh test `ws2_32` + `debug::crash_format` PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/Cargo.toml crates/windows-runtime/src/net_crypto/net_types.rs crates/linux-host/Cargo.toml crates/linux-host/src/win32/ws2_32/mod.rs crates/linux-host/src/debug/crash.rs
git commit -m "fix(test-isolation): gate test-only hooks behind cfg(test) and dev-only test-hooks feature"
```

---

### Task 2: Ekstrak 6 Blok Unit Test Inline `>= 80` Baris di `portable-executable` (1.091 Baris)

**Files:**
- Modify: `crates/portable-executable/src/{exception,import,header,export,relocation,tls}.rs`
- Create: `crates/portable-executable/src/{exception,import,header,export,relocation,tls}_tests.rs`

**Interfaces:**
- Consumes: Baseline `portable-executable` = `22` unit test.
- Produces: 6 file sibling `<stem>_tests.rs` dengan header copyright resmi dan deklarasi `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` di masing-masing file produksi (0 perubahan API publik).

- [ ] **Step 1: Ekstrak seluruh 6 blok `#[cfg(test)] mod tests { ... }` ke `<stem>_tests.rs`**

Untuk setiap file target (`exception.rs` 265L, `import.rs` 219L, `header.rs` 201L, `export.rs` 166L, `relocation.rs` 121L, `tls.rs` 119L):
1. Buat `crates/portable-executable/src/<stem>_tests.rs` diawali baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` + doc komentar modul `//! Unit test ...`, diikuti isi di dalam blok `mod tests { ... }` (de-indent 4 spasi secara bersih).
2. Ganti blok inline di `crates/portable-executable/src/<stem>.rs` dengan:
   ```rust
   #[cfg(test)]
   #[path = "<stem>_tests.rs"]
   mod tests;
   ```

- [ ] **Step 2: Verifikasi GREEN (Clippy, jumlah test eksak `== 22`, Miri, & audit 0 blok inline `>= 80` baris)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
COUNT=$(cargo test -p portable-executable -- --list 2>/dev/null | grep -c ': test$') && \
test "$COUNT" -eq 22 && echo "portable-executable test count OK: $COUNT" && \
cargo +nightly miri test -p portable-executable
```
Expected: 0 warning Clippy, `portable-executable test count OK: 22`, Miri 22/22 PASS (0 UB, 0 leak).

- [ ] **Step 3: Commit**

```bash
git add crates/portable-executable/src/
git commit -m "refactor(portable-executable): extract inline unit tests >= 80 lines into sibling *_tests.rs files"
```

---

### Task 3: Ekstrak 15 Blok Unit Test Inline `>= 80` Baris di `windows-runtime` (2.322 Baris)

**Files:**
- Modify & Create sibling `*_tests.rs` (15 pasang):
  - `crates/windows-runtime/src/sync/{ntsync,service_table}.rs` → `*_tests.rs` (350L, 90L)
  - `crates/windows-runtime/src/input/{cursor_bitmap,input_fabric,xinput_types}.rs` → `*_tests.rs` (243L, 155L, 116L)
  - `crates/windows-runtime/src/core/{handle_table,pe_synth,diagnostics,module_table,virtual_memory,path,hw_topology,gpu_select,path_cch}.rs` → `*_tests.rs` (220L, 203L, 167L, 147L, 131L, 130L, 100L, 96L, 82L)
  - `crates/windows-runtime/src/net_crypto/crt_ext.rs` → `crt_ext_tests.rs` (92L)

**Interfaces:**
- Consumes: Baseline `windows-runtime` = `119` unit test.
- Produces: 15 file sibling `<stem>_tests.rs` ber-header copyright resmi dengan `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` (0 perubahan API publik, tetap `#![no_std]` dan 0 `unsafe`).

- [ ] **Step 1: Ekstrak seluruh 15 blok `#[cfg(test)] mod tests { ... }` ke `<stem>_tests.rs`**

Terapkan pola ekstraksi identik Task 2 untuk ke-15 file target di atas (baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`, tanpa menambah `#[allow]` atau mengubah visibilitas item private).

- [ ] **Step 2: Verifikasi GREEN (Clippy, jumlah test eksak `== 119`, & Miri penuh)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
COUNT=$(cargo test -p windows-runtime -- --list 2>/dev/null | grep -c ': test$') && \
test "$COUNT" -eq 119 && echo "windows-runtime test count OK: $COUNT" && \
cargo test -p windows-runtime --lib && \
cargo +nightly miri test -p windows-runtime
```
Expected: 0 warning Clippy, `windows-runtime test count OK: 119`, seluruh 119 test & Miri PASS (0 UB, 0 leak).

- [ ] **Step 3: Commit**

```bash
git add crates/windows-runtime/src/
git commit -m "refactor(windows-runtime): extract inline unit tests >= 80 lines into sibling *_tests.rs files"
```

---

### Task 4: Ekstrak 22 Blok Unit Test Inline `>= 80` Baris di `linux-host` (3.071 Baris)

**Files:**
- Modify & Create sibling `*_tests.rs` (22 pasang):
  - `crates/linux-host/src/platform/{filesystem,ntsync_device,hw_info,prefix_materializer,nt_syscall_trap,seh_host}.rs` → `*_tests.rs` (237L, 126L, 114L, 112L, 99L, 94L)
  - `crates/linux-host/src/runtime/{hid_hook,process_heap,job_object,process_manager}.rs` → `*_tests.rs` (226L, 156L, 149L, 149L)
  - `crates/linux-host/src/ipc/namespace.rs` → `namespace_tests.rs` (118L)
  - `crates/linux-host/src/debug/stub_log.rs` → `stub_log_tests.rs` (83L)
  - `crates/linux-host/src/win32/{guest_mem,pe_export_image,handles}.rs` → `*_tests.rs` (168L, 97L, 85L)
  - `crates/linux-host/src/win32/advapi32/security_sd.rs` → `security_sd_tests.rs` (200L)
  - `crates/linux-host/src/win32/kernel32/ext_a.rs` → `ext_a_tests.rs` (192L; **wajib** sibling di `kernel32/`, **bukan** file yatim di `kernel32/tests/`)
  - `crates/linux-host/src/win32/ntdll/{registry,process_info,file_section,zw_stubs}.rs` → `*_tests.rs` (175L, 148L, 136L, 83L)
  - `crates/linux-host/src/win32/misc/pdh.rs` → `pdh_tests.rs` (124L)

**Interfaces:**
- Consumes: Baseline `linux-host` = `324` unit test, `executable-runner` = `37` E2E test.
- Produces: 22 file sibling `<stem>_tests.rs` ber-header copyright resmi dengan `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` (0 perubahan API publik, tetap `#![no_std]` non-test).

- [ ] **Step 1: Ekstrak seluruh 22 blok `#[cfg(test)] mod tests { ... }` ke `<stem>_tests.rs`**

Terapkan pola ekstraksi identik Task 2 untuk ke-22 file target di atas (khusus `ext_a.rs`, taruh di `crates/linux-host/src/win32/kernel32/ext_a_tests.rs`).

- [ ] **Step 2: Verifikasi GREEN (Clippy, jumlah test eksak `linux-host == 324` & `executable-runner == 37`)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
COUNT_LH=$(cargo test -p linux-host -- --list 2>/dev/null | grep -c ': test$') && \
COUNT_ER=$(cargo test -p executable-runner -- --list 2>/dev/null | grep -c ': test$') && \
test "$COUNT_LH" -eq 324 && test "$COUNT_ER" -eq 37 && \
echo "linux-host=$COUNT_LH executable-runner=$COUNT_ER OK" && \
cargo test -p linux-host --lib && \
cargo test -p executable-runner
```
Expected: 0 warning Clippy, `linux-host=324 executable-runner=37 OK`, seluruh 324 + 37 test PASS.

- [ ] **Step 3: Commit**

```bash
git add crates/linux-host/src/
git commit -m "refactor(linux-host): extract inline unit tests >= 80 lines into sibling *_tests.rs files"
```

---

### Task 5: Ekstrak 11 Blok Unit Test Inline `>= 80` Baris di `wayland-runner` (1.974 Baris)

**Files:**
- Modify & Create (11 pasang):
  - `crates/wayland-runner/src/win32/gdiplus/mod.rs` → `#[cfg(test)] mod tests;` + Create `crates/wayland-runner/src/win32/gdiplus/tests.rs` (133L)
  - `crates/wayland-runner/src/backend/input/xkb.rs` → **`#[cfg(test)] #[path = "xkb_tests.rs"] pub(crate) mod tests;`** + Create `crates/wayland-runner/src/backend/input/xkb_tests.rs` (122L; **wajib** mempertahankan `pub(crate)` untuk `backend/wayland/tests.rs:377`)
  - `crates/wayland-runner/src/backend/process/spawner.rs` → `spawner_tests.rs` (369L)
  - `crates/wayland-runner/src/profile.rs` → `profile_tests.rs` (285L)
  - `crates/wayland-runner/src/graphics_sync.rs` → `graphics_sync_tests.rs` (282L)
  - `crates/wayland-runner/src/doctor.rs` → `doctor_tests.rs` (178L)
  - `crates/wayland-runner/src/backend/vulkan/gpu_select.rs` → `gpu_select_tests.rs` (148L)
  - `crates/wayland-runner/src/backend/audio/fallback.rs` → `fallback_tests.rs` (144L)
  - `crates/wayland-runner/src/backend/net_crypto/hooks.rs` → `hooks_tests.rs` (144L)
  - `crates/wayland-runner/src/win32/ole/com_base.rs` → `com_base_tests.rs` (89L)
  - `crates/wayland-runner/src/launch_env.rs` → `launch_env_tests.rs` (80L)

**Interfaces:**
- Consumes: Baseline `wayland-runner` = `226` test (`224` unit + `2` integration `multiprocess_ipc`); `backend/wayland/tests.rs:377` mengimpor `crate::backend::input::xkb::tests::{MINIMAL_US_KEYMAP, write_pipe_fd}`.
- Produces: 11 file test terpisah ber-header copyright resmi; **0** blok `#[cfg(test)]` inline `>= 80` baris tersisa di seluruh workspace.

- [ ] **Step 1: Ekstrak seluruh 11 blok `#[cfg(test)]` ke file test terpisah**

1. `win32/gdiplus/mod.rs` → `win32/gdiplus/tests.rs` dengan `#[cfg(test)] mod tests;`.
2. `backend/input/xkb.rs` → `backend/input/xkb_tests.rs` dengan `#[cfg(test)] #[path = "xkb_tests.rs"] pub(crate) mod tests;`.
3. 9 file sibling sisanya → `<stem>_tests.rs` dengan `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;`.

- [ ] **Step 2: Verifikasi GREEN (Clippy, jumlah test eksak `== 226`, & 0 blok inline `>= 80` baris se-workspace)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
COUNT=$(cargo test -p wayland-runner -- --list 2>/dev/null | grep -c ': test$') && \
test "$COUNT" -eq 226 && echo "wayland-runner test count OK: $COUNT" && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: 0 warning Clippy, `wayland-runner test count OK: 226`, seluruh 224 unit + 2 integration test (termasuk `backend::wayland::tests` yang memakai `xkb::tests`) PASS.

- [ ] **Step 3: Commit**

```bash
git add crates/wayland-runner/src/
git commit -m "refactor(wayland-runner): extract inline unit tests >= 80 lines into separate test files"
```

---

### Task 6: Profil Distribusi `[profile.dist]`, `scripts/package-release.sh`, & `.github/workflows/ci-release.yml`

**Files:**
- Modify: `Cargo.toml`
- Modify: `scripts/package-release.sh`
- Modify: `.github/workflows/ci-release.yml`

**Interfaces:**
- Consumes: `.cargo/config.toml` (`-C target-cpu=x86-64-v3`), `versions.env`, `tools/steam-shim/build.sh`.
- Produces:
  - `[profile.dist]` di `Cargo.toml` (`inherits = "release"`, `lto = "fat"`, `codegen-units = 1`, `debug = false`, `strip = "symbols"`), sambil menjaga `[profile.release]` (`panic = "abort"`, `debug = true`) tidak berubah.
  - `scripts/package-release.sh` membangun `cargo build --profile dist -p wayland-runner`, memaketkan `target/dist/dolphin-shadow`, menghapus `strip --strip-unneeded`, memverifikasi 0 section DWARF `.debug_*` & 0 `.symtab` via `llvm-readelf -SW` / `readelf -SW`, dan mencetak ukuran binary + arsip.
  - `.github/workflows/ci-release.yml` (job `package-release`) menegakkan **kedua** kebijakan: binary distribusi ter-strip penuh (`llvm-readelf -SW`) **dan** `cargo build --release -p wayland-runner` menghasilkan `target/release/dolphin-shadow` dengan `with debug_info`.

- [ ] **Step 1: Catat baseline ukuran binary `release` & `release + strip --strip-unneeded` sebelum perubahan**

Run:
```bash
cargo build --release -p wayland-runner && \
cp target/release/dolphin-shadow /tmp/wave5_baseline_stripped && \
strip --strip-unneeded /tmp/wave5_baseline_stripped && \
stat -c '%s %n' target/release/dolphin-shadow /tmp/wave5_baseline_stripped && \
rm -f /tmp/wave5_baseline_stripped
```
Expected: Tercatat ukuran byte baseline (`target/release/dolphin-shadow` ~55 MB dengan `debug_info`, dan salinan pasca `strip --strip-unneeded`) untuk perbandingan setelah `[profile.dist]`.

- [ ] **Step 2: Tambahkan `[profile.dist]` ke `Cargo.toml` dan perbarui `scripts/package-release.sh` & `.github/workflows/ci-release.yml`**

1. `Cargo.toml`: tambahkan di bawah `[profile.release]` (jangan ubah `[profile.release]`):
   ```toml
   [profile.dist]
   inherits = "release"
   lto = "fat"
   codegen-units = 1
   debug = false
   strip = "symbols"
   ```
2. `scripts/package-release.sh`:
   - Ubah `(cd "${REPO_ROOT}" && cargo build --release -p wayland-runner)` menjadi `(cd "${REPO_ROOT}" && cargo build --profile dist -p wayland-runner)`.
   - Ganti `install -m 0755 "${REPO_ROOT}/target/release/dolphin-shadow" "${STAGE}/dolphin-shadow"` + `strip --strip-unneeded "${STAGE}/dolphin-shadow"` (dan komentar lamanya) menjadi `install -m 0755 "${REPO_ROOT}/target/dist/dolphin-shadow" "${STAGE}/dolphin-shadow"`.
   - Tambahkan verifikasi ELF ter-strip otomatis sebelum pengarsipan: pilih `READELF_BIN` (`llvm-readelf` jika ada, else `readelf`), gagal jika `"${READELF_BIN}" -SW "${STAGE}/dolphin-shadow"` masih memuat `\.debug_(info|line|abbrev|str|loc|ranges|aranges|frame|rnglists|loclists|addr|line_str)` atau `\.symtab`, lalu cetak ukuran binary (`ls -lh "${STAGE}/dolphin-shadow"`).
3. `.github/workflows/ci-release.yml` (job `package-release`):
   - Pada step `Verify tarball checksum, debuginfo policy, and contents`:
     - Verifikasi `target/dist/dolphin-shadow` dan `"${PKG_DIR}/dolphin-shadow"` bebas DWARF `.debug_*` & `.symtab` via `llvm-readelf -SW`.
     - Tambahkan `cargo build --release -p wayland-runner` diikuti `file target/release/dolphin-shadow | grep -q "with debug_info"` agar kebijakan ganda `[profile.release]` + `[profile.dist]` selalu diuji CI.

- [ ] **Step 3: Verifikasi GREEN (`win64-runner` `--profile dist` + `hello_minimal.exe`, `package-release.sh`, audit ELF & ukuran)**

Run:
```bash
bash -n scripts/package-release.sh && \
cargo build --profile dist -p executable-runner && \
target/dist/win64-runner run /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/fixtures/windows-hello/build/hello_minimal.exe && \
rm -rf /tmp/wave5_dist && \
RUNTIME_DIR=/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/build/runtime-dlls \
  bash scripts/package-release.sh --no-fetch --out-dir /tmp/wave5_dist && \
(cd /tmp/wave5_dist && sha256sum -c dolphin-shadow-*-linux-x86_64-v3.tar.zst.sha256) && \
stat -c '%s %n' target/release/dolphin-shadow target/dist/dolphin-shadow /tmp/wave5_dist/dolphin-shadow-*-linux-x86_64-v3.tar.zst && \
file target/release/dolphin-shadow | grep -q "with debug_info" && \
(! readelf -SW target/dist/dolphin-shadow | grep -E '\.debug_(info|line|abbrev|str|loc|ranges|aranges|frame|rnglists|loclists|addr|line_str)|\.symtab') && \
(! strings target/dist/dolphin-shadow | grep -E 'reset_first_request_gate_for_test|clear_module_snapshots|_for_test') && \
rm -rf /tmp/wave5_dist
```
Expected:
- `target/dist/win64-runner` menjalankan `hello_minimal.exe` exit `0` tanpa crash/stack-overflow (`memory_intrinsics.rs` aman di bawah `lto = "fat"` + `x86-64-v3`).
- `target/dist/dolphin-shadow` menyusut signifikan dibanding baseline, **0** DWARF `.debug_*`, **0** `.symtab`, **0** string hook test.
- `target/release/dolphin-shadow` tetap `with debug_info`.

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml scripts/package-release.sh .github/workflows/ci-release.yml
git commit -m "build(dist): add fat-LTO stripped dist profile and enforce dual release/dist policy in packaging and CI"
```

---

### Task 7: Gerbang Verifikasi Menyeluruh, Audit Statis `AGENTS.md`, & Live Smoke pada `target/dist/dolphin-shadow`

**Files:**
- Verify only (perbaiki bila ada temuan atau regresi).

**Interfaces:**
- Consumes: Seluruh commit Task 1–6 di `.worktrees/wave-5`.
- Produces: Bukti segar audit statis 100% bersih, Clippy 0w, Miri PASS, invarian jumlah test `>= 728` lintas 5 crate, tabel perbandingan ukuran ELF/tarball, dan verifikasi live `target/dist/dolphin-shadow` (`doctor`, `dx12_smoke.exe`, WuWa DX11/DX12, HSR, ZZZ).

- [ ] **Step 1: Jalankan audit statis menyeluruh (`AGENTS.md`, 0 inline test `>= 80` baris, 0 pasangan `<stem>.rs` + `<stem>/`)**

Run:
```bash
echo "=== 1. NO ALLOW / UNWRAP / EXPECT IN DIFF ===" && \
(git diff 1cd5bab..HEAD -- 'crates/**/*.rs' | rg '^\+.*(#!?\[allow\(|\.unwrap\(|\.expect\()' || echo "CLEAN: no allow/unwrap/expect") && \
echo "=== 2. NO BANNED LABELS OR HOME PATH IN CRATES DIFF ===" && \
(git diff 1cd5bab..HEAD -- 'crates/**/*.rs' | rg -i '^\+.*(/home/budicuy|wave[0-9]|milestone_)' || echo "CLEAN: no banned labels") && \
echo "=== 3. COPYRIGHT HEADERS ON ALL ADDED/MODIFIED RS FILES ===" && \
for f in $(git diff --name-only --diff-filter=AM 1cd5bab..HEAD -- 'crates/**/*.rs'); do \
  head -n 1 "$f" | grep -qx '// Copyright (c) budicuy by dolphin developer 2026' || { echo "BAD HEADER: $f"; exit 1; }; \
done && echo "CLEAN: all headers valid" && \
echo "=== 4. NO <stem>.rs + <stem>/ PAIRS & 0 INLINE TEST BLOCKS >= 80 LINES ===" && \
python3 - <<'PY'
import os, re, sys
bad_pairs = []
big_inline = []
for root, dirs, files in os.walk("crates"):
    dset = set(dirs)
    for fn in sorted(files):
        if not fn.endswith(".rs"):
            continue
        stem = fn[:-3]
        if stem in dset:
            bad_pairs.append(os.path.join(root, fn))
        if fn.endswith("tests.rs") or "/tests/" in root:
            continue
        p = os.path.join(root, fn)
        if p.startswith("crates/executable-runner/tests/"):
            continue
        with open(p) as f:
            lines = f.readlines()
        for i, l in enumerate(lines):
            if re.match(r'^\s*#\[cfg\(test\)\]\s*$', l):
                for j in range(i+1, min(len(lines), i+4)):
                    if re.match(r'^\s*(pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{', lines[j]):
                        depth = 0
                        end = j
                        for k in range(j, len(lines)):
                            depth += lines[k].count('{') - lines[k].count('}')
                            end = k
                            if depth <= 0:
                                break
                        if end - i + 1 >= 80:
                            big_inline.append((end - i + 1, p))
                        break
if bad_pairs:
    print("BAD PAIRS:", bad_pairs); sys.exit(1)
if big_inline:
    print("REMAINING >= 80L INLINE TESTS:", big_inline); sys.exit(1)
print("CLEAN: 0 stem pairs, 0 inline test blocks >= 80 lines")
PY
echo "=== 5. FILE LINE CAPS (> 950 LINES, NON-GENERATED) ===" && \
find crates/ -name '*.rs' ! -path '*/vulkan/thunks.rs' -print0 | xargs -0 wc -l | awk '$1 > 950 && $2 != "total"' | sort -n
```
Expected: Audit 1–4 mencetak `CLEAN`; audit 5 menunjukkan **0** file produksi `> 1.000` baris dan **0** file total `> 1.200` baris.

- [ ] **Step 2: Jalankan gerbang penuh Clippy, Miri (`x86-64-v3`), & seluruh 728 test workspace**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo test --workspace --exclude wayland-runner && \
cargo test -p wayland-runner -- --test-threads=1 && \
TOTAL=0; \
for pkg in portable-executable windows-runtime linux-host executable-runner wayland-runner; do \
  n=$(cargo test -p "$pkg" -- --list 2>/dev/null | grep -c ': test$'); \
  echo "$pkg: $n"; TOTAL=$((TOTAL + n)); \
done; echo "TOTAL_TESTS=$TOTAL"; test "$TOTAL" -ge 728
```
Expected: 0 warning Clippy, Miri 100% PASS (22 + 119), seluruh test workspace PASS, `TOTAL_TESTS >= 728`.

- [ ] **Step 3: Live smoke check pada `target/dist/dolphin-shadow` (`doctor`, `dx12_smoke.exe`, WuWa DX11/DX12, HSR, ZZZ)**

1. Jalankan dari root repo utama (`/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`) menggunakan `BIN=.worktrees/wave-5/target/dist/dolphin-shadow`:
   - `WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 "$BIN" doctor` → exit `0` (`0 fail`, `x86-64-v3 ok`, `[nvidia/nvidia]`, `gpl=yes`, `graphics-dlls` ok).
   - `dx12_smoke.exe` (prefix `/tmp/wave5_dx12`): quiet `RC=0 STDERR_BYTES=0 PASS: dx12-smoke-present`; `DEBUG_INFO=1` `DRC=0 PASS: dx12-smoke-present`.
   - Smoke singkat 15s (prefix `/tmp/wave5_*`) untuk WuWa DX11, WuWa DX12, HSR DX11, dan ZZZ DX11 → semuanya `RC=124`, `STDERR_BYTES=0`, 0 hit fatal/panic/segfault.
   - Bersihkan `/tmp/wave5_*` dan pastikan `ORPHANS: 0` (`dolphin-shadow`/`exe`).
