<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Milestone 5 Wave 5C — Eksekusi Pendekatan 1 (Visual DX11 Wayland, `OpenProcessToken`/CryptoAPI, Pembersihan Minor Wave 4C, & Uji Live `StarRail.exe`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mempromosikan stub panas `OpenProcessToken`/`GetTokenInformation` dan legacy CryptoAPI (`CryptAcquireContext*`/`CryptCreateHash`/`CryptHashData`/`CryptGetHashParam`) di atas `CryptoProvider`, membereskan minor prioritas Wave 4C, menambahkan telemetri presentasi frame `vkQueuePresentKHR`, lalu menjalankan iterasi live **Pendekatan 1** atas `StarRail.exe` hingga frame DX11 tampil nyata di jendela Wayland, mengamati `mhypbase.dll` (`[SCM]`/`[DEVIO]`), dan mendorong sejauh mungkin menuju layar judul/login & playable (dengan pelaporan faktual atas batas keras 1A/CEF bila terpicu).

**Architecture:** `token_crypto_wave5c.rs` di `linux-host` (`#![no_std]`, nol `libc`/OpenSSL) menyediakan handle token sintetis bertag (terisolasi dari `HandleTable`, ditutup aman oleh `CloseHandle`) dan mesin state hash legacy CryptoAPI yang mendelegasikan komputasi ke trait `CryptoProvider` M4 (`OpenSslCryptoProvider` di `wayland-runner`). Pembersihan tipe fixed-width `u64` (`MapViewOfFileEx`/`HeapCompact`) dan serialisasi `ACTIVE_RUNTIME_TEST_LOCK` dilakukan di `linux-host`, sementara perbaikan parser modifier `wvsprintfA`, regression test `EnumDisplaySettingsW`, dan counter presentasi `[VISUAL] vkQueuePresentKHR` ditempatkan di `wayland-runner`. Seluruh temuan uji live `StarRail.exe` (15s → 60s → sesi visual) diperbaiki secara iteratif memakai TDD ketat.

**Tech Stack:** Rust 2024 (`#![no_std]` 4 crate inti + `std`/`dlopen` khusus `wayland-runner`), DXVK v3.2.1 (`dxgi.dll`/`d3d11.dll`), Wayland native (`libwayland-client.so.0`), `spectacle` (capture visual non-interaktif bila jendela tampil), Miri nightly, Clippy `-D warnings`.

**Spec:** [2026-12-29-milestone5-full-plugins-visual-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone5-full-plugins-visual-playable-design.md)

## Global Constraints

- **Isolasi repo:** Dilarang memodifikasi atau menyalin kode dari `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`. Jangan pernah meng-commit biner berhak cipta (`StarRail.exe`, DLL game, DXVK, atau redistributable Microsoft).
- **Penamaan & copyright:** Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, biner, `Cargo.toml`, komentar, atau output CLI (kecuali nama folder root dan baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` pada setiap berkas `.rs`). Dilarang hardcode logika berdasarkan nama game (`"StarRail.exe"`, `"HoYoKProtect"`, dsb.).
- **Kualitas & keamanan Rust:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`/`.expect()` di 4 crate inti, `dead_code = "deny"`, komentar bergaya Linux kernel-doc (`# Parameters`/`# Returns`/`# Context`) pada API publik dan `// SAFETY:` di atas setiap blok `unsafe`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]`, struct ABI `#[repr(C)]` fixed-width + compile-time `size_of`/`offset_of!` asserts, seluruh `extern "win64"` hanya memakai tipe fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, tanpa `usize`/`isize`), `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance, inline-first `[T; N]` / `SmallVec`.
- **Kemurnian 4 crate inti:** `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner` wajib tetap `#![no_std]`, bebas `std`/`libc`/OpenSSL/grafis, Miri-verified (`portable-executable` + `windows-runtime`), **NTSync-only**, dan **Wayland-only**.
- **Aturan batas tegas `mhypbase.dll` / `HoYoKProtect.sys` (Keputusan 1A M4/M5):** Jalankan `--driver-mode=safe` lebih dulu dan selaraskan respons `[SCM]`/`[DEVIO]` sesuai trace empiris. Eskalasi ke `DriverMode::Host` hanya dilakukan bila bukti live mewajibkan eksekusi `.sys` nyata DAN `.sys` tidak membutuhkan pergantian `TEB↔KPCR` pada `GS`, emulasi instruksi privileged via `SIGILL`, atau sintesis `KTHREAD`/`KPROCESS`/`MDL`/`DPC`/`ExEventObjectType`. Kredensial login user tidak boleh disimpan atau diotomatisasi; login interaktif diserahkan ke user.
- **Catatan status pra-Wave 5C:** Perbaikan `user32_enum_display_settings_w` (`mode_num == 0 | u32::MAX | u32::MAX - 1` → `1`, lainnya → `0`) sudah masuk di commit `a61c080` (Wave 5B Task 4); Wave 5C menguncinya dengan regression test langsung + E2E.

## Review Focus

1. **Isolasi handle token & CryptoAPI terhadap `HandleTable` (`CloseHandle` & double-close):** Handle token sintetis (`0x544F_...`), provider CryptoAPI (`0x4350_...`), dan hash CryptoAPI (`0x4348_...`) tidak boleh bertabrakan dengan handle `HandleTable` / SCM / BCrypt; `CloseHandle(token)` wajib mengembalikan `1` pada penutupan pertama dan `0` pada double-close, sedangkan `GetTokenInformation` pada token yang sudah ditutup wajib gagal aman dengan `ERROR_INVALID_HANDLE (6)` (diuji di Task 1 & Task 3).
2. **Keamanan layout `TOKEN_USER` + SID & batas buffer `GetTokenInformation` / `CryptGetHashParam`:** Pada `GetTokenInformation(TokenUser)`, pointer `SID` di dalam `TOKEN_USER` wajib menunjuk alamat tepat di dalam buffer pemanggil (`buf + 16`) dengan pemeriksaan overflow/alignment serta `ERROR_INSUFFICIENT_BUFFER (122)` + penulisan `*return_length` yang akurat saat buffer null atau terlalu kecil; `CryptGetHashParam(HP_HASHVAL)` wajib mengembalikan `ERROR_MORE_DATA (234)` + `*pdw_data_len = digest_len` saat kapasitas tidak cukup, dan menolak mutasi/penggunaan handle setelah `CryptDestroyHash` (diuji di Task 1 & Task 3).
3. **Parser modifier `user32_wvsprintf_a` tanpa salah geser `va_list`:** Format seperti `"%08x %ld %.3s %p %% %I64x"` wajib membaca tepat jumlah argumen yang benar, tidak panik pada lebar/presisi ekstrem, selalu menulis null terminator pada batas `<= 1024` byte, dan aman saat `args_ptr` null (diuji di Task 2 & Task 3).
4. **Determinisme test paralel & disiplin ABI fixed-width:** Seluruh test `make_test_state*()` di `win64_api.rs`/`kernel32_wave3a.rs`/`scm_device_api.rs` wajib memegang `ACTIVE_RUNTIME_TEST_LOCK` agar bebas flake FD-reuse paralel; `k32_map_view_of_file_ex` dan `k32_heap_compact` wajib 100% fixed-width `u64` tanpa `usize` (diuji di Task 2).
5. **Kejujuran bukti live `StarRail.exe` & kebersihan proses/temp:** Uji live `StarRail.exe` wajib melaporkan angka nyata (`RC`, frame `[VISUAL] vkQueuePresentKHR`, jejak `[SCM]`/`[DEVIO]`, screenshot visual bila jendela muncul, serta bloker eksak bila tertahan), menuntaskan setiap perbaikan live lewat siklus TDD RED→GREEN, dan memastikan **0 proses zombie** serta direktori `/tmp/hsr_m5c*` bersih di akhir (diuji di Task 4 & Task 5).

---

### Task 1: `linux-host` — Promosi `OpenProcessToken` / `GetTokenInformation` & Legacy CryptoAPI (`CryptAcquireContext*` / `Crypt*Hash*`) di Atas `CryptoProvider`

**Files:**
- Create: `crates/linux-host/src/token_crypto_wave5c.rs` (tabel token sintetis bertag `0x544F_...` + `OpenProcessToken` + `GetTokenInformation` untuk `TokenUser (1)` & `TokenElevation (20)` + `is_token_handle`/`close_token_handle`; tabel provider `0x4350_...` & hash `0x4348_...` untuk `CryptAcquireContextA/W`, `CryptReleaseContext`, `CryptCreateHash`, `CryptHashData`, `CryptGetHashParam`, `CryptDestroyHash` berbasis `crate::crypto_provider::with_crypto_provider` / `CryptoProvider::hash_oneshot`)
- Modify: `crates/linux-host/src/crypto_provider.rs` (ekspor helper `pub(crate) fn compute_hash_oneshot(alg: CryptoAlgorithm, data: &[u8], out: &mut [u8]) -> Option<usize>` agar `token_crypto_wave5c.rs` memakai backend OpenSSL yang sama tanpa duplikasi)
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (ganti 9 stub `OpenProcessToken`, `GetTokenInformation`, `CryptAcquireContextA/W`, `CryptCreateHash`, `CryptHashData`, `CryptGetHashParam`, `CryptDestroyHash`, `CryptReleaseContext` ke handler nyata `token_crypto_wave5c`)
- Modify: `crates/linux-host/src/win64_api.rs` (di `close_handle_inner`: cek `crate::token_crypto_wave5c::is_token_handle(handle.0)` sebelum `self.handles.remove(handle)` agar `CloseHandle(token)` menutup token secara bersih)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi `pub mod token_crypto_wave5c;`)

**Interfaces:**
- Consumes: `crate::crypto_provider::CryptoProvider`, `windows_runtime::crypto_types::CryptoAlgorithm`, `crate::win64_api::set_last_error_code`
- Produces:
  - `token_crypto_wave5c::{is_token_handle, close_token_handle, advapi32_open_process_token, advapi32_get_token_information, advapi32_crypt_acquire_context_a, advapi32_crypt_acquire_context_w, advapi32_crypt_release_context, advapi32_crypt_create_hash, advapi32_crypt_hash_data, advapi32_crypt_get_hash_param, advapi32_crypt_destroy_hash}`
  - ABI fixed-width struct `TokenUserLayout` (`16` byte: `sid_ptr: u64`, `attributes: u32`, `padding: u32`) + `SyntheticSidLayout` (`12` byte: `revision: u8`, `sub_authority_count: u8`, `identifier_authority: [u8; 6]`, `sub_authority0: u32`) beserta compile-time `size_of`/`offset_of!` asserts.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

Tambahkan pada `crates/linux-host/src/token_crypto_wave5c.rs`:
- `token_wave5c_open_get_elevation_user_sid_and_double_close_lifecycle`:
  - Uji `OpenProcessToken(u64::MAX, 0x0008, &mut tok)` → `1`, `is_token_handle(tok) == true`.
  - Uji `GetTokenInformation(tok, 20 /* TokenElevation */, ...)` dengan buffer kecil (`0` → `ERROR_INSUFFICIENT_BUFFER = 122`, `ret_len == 4`), lalu buffer 4 byte (`1`, nilai `0`).
  - Uji `GetTokenInformation(tok, 1 /* TokenUser */, ...)` probe ukuran (`0` → `ret_len == 28`), lalu buffer 28 byte (`1`, `sid_ptr == buf.as_ptr().addr() + 16`, `revision == 1`, `sub_authority_count == 1`).
  - Uji `close_token_handle(tok) == true`, double-close `false`, dan `GetTokenInformation(tok, 20, ...)` pasca-close mengembalikan `0` (`ERROR_INVALID_HANDLE = 6`) (Review Focus #1 & #2).
- `legacy_crypto_wave5c_sha256_hash_round_trip_more_data_and_destroy_safety`:
  - Pasang mock `CryptoProvider` deterministik, uji `CryptAcquireContextW` → `CryptCreateHash(CALG_SHA_256 = 0x800C)` → `CryptHashData` (2 chunk) → `CryptGetHashParam(HP_HASHSIZE = 4)` → `32`, `CryptGetHashParam(HP_HASHVAL = 2)` dengan buffer terlalu kecil (`0`, `ERROR_MORE_DATA = 234`, `len == 32`), lalu buffer 32 byte (`1`, digest cocok), `CryptDestroyHash`, panggilan ulang pasca-destroy gagal (`0`), dan `CryptReleaseContext` (Review Focus #2).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- token_wave5c_open legacy_crypto_wave5c_sha256`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `token_crypto_wave5c.rs`, `compute_hash_oneshot`, dan hubungkan ke `os_builtins_wave3a.rs` & `win64_api.rs`**

- Pastikan seluruh fungsi `extern "win64"` 100% fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, nol `usize`/`isize`).
- Pastikan `GetSidSubAuthority` / `GetSidSubAuthorityCount` (jika dipanggil terhadap `SyntheticSidLayout`) tetap aman bila suatu saat dihubungkan, dan seluruh operasi pointer memakai `write_unaligned`/`read_unaligned`.
- Hapus 9 `define_traced_stub!` lama di `os_builtins_wave3a.rs` agar nol `dead_code`.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): promote OpenProcessToken/GetTokenInformation and legacy CryptoAPI hashing over CryptoProvider"
```

---

### Task 2: Pembersihan Minor Prioritas Wave 4C (`u64` Fixed-Width, `ACTIVE_RUNTIME_TEST_LOCK`, `wvsprintfA` Modifiers, Regression `EnumDisplaySettingsW`) & Telemetri `[VISUAL] vkQueuePresentKHR`

**Files:**
- Modify: `crates/linux-host/src/iocp_threadpool_api.rs` (`k32_map_view_of_file_ex` `num_bytes: u64`, `k32_heap_compact -> u64`)
- Modify: `crates/linux-host/src/win64_api.rs` (pastikan seluruh test pemanggil `make_test_state()` memegang `ACTIVE_RUNTIME_TEST_LOCK`)
- Modify: `crates/linux-host/src/kernel32_wave3a.rs` (pastikan test pemanggil `make_test_state_for_sibling()` memegang `ACTIVE_RUNTIME_TEST_LOCK`)
- Modify: `crates/linux-host/src/scm_device_api.rs` (pastikan test pemanggil `make_test_state_for_sibling()` memegang `ACTIVE_RUNTIME_TEST_LOCK`)
- Modify: `crates/wayland-runner/src/user32_api.rs` (perbaiki parser modifier & `%p` di `user32_wvsprintf_a`, tambah regression test `user32_enum_display_settings_w_stops_enumeration_past_mode_zero`)
- Modify: `crates/wayland-runner/src/vulkan_bridge.rs` (tambah `PRESENT_FRAME_COUNT: AtomicU64`, `presented_frame_count() -> u64`, dan log ringkas terkontrol `[VISUAL] vkCreateWaylandSurfaceKHR ...` serta `[VISUAL] vkQueuePresentKHR frame=#N (rc=...)` pada frame `1, 10, 60` dan tiap kelipatan `300` atau saat `rc != 0`)

**Interfaces:**
- Consumes: `ACTIVE_RUNTIME_TEST_LOCK`, `DevModeWLayout`, `vk_queue_present_via_slot`
- Produces:
  - 0 `usize`/`isize` pada `k32_map_view_of_file_ex` dan `k32_heap_compact`.
  - Seluruh test `make_test_state*()` terserialisasi pada `ACTIVE_RUNTIME_TEST_LOCK` (Review Focus #4).
  - `user32_wvsprintf_a` mendukung flag (`-`/`+`/` `/`#`/`0`), lebar, `.presisi`, modifier (`h`/`l`/`ll`/`I64`), dan `%p` (Review Focus #3).
  - Log `[VISUAL] vkQueuePresentKHR frame=#1 (rc=0)` untuk verifikasi presentasi frame DX11 Wayland nyata.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/wayland-runner/src/user32_api.rs`:
  - Perluas `user32_wave4c_enum_thread_windows_send_callback_and_wvsprintf_a` atau tambah `user32_wvsprintf_a_parses_width_precision_long_and_pointer_modifiers` yang menguji `"%08x %ld %.3s %p %% %I64x"` dengan `args = [0xAB, -7i64 as u64, "abcdef", 0x1234_5678, 0x1_0000_0001]` → menghasilkan `"000000ab -7 abc 0000000012345678 % 100000001"` (Review Focus #3).
  - Tambah `user32_enum_display_settings_w_stops_enumeration_past_mode_zero` menguji `mode_num == 0`, `u32::MAX`, `u32::MAX - 1` → `1` dan `mode_num == 1` / `2` → `0`.
- `crates/wayland-runner/src/vulkan_bridge.rs`:
  - Tambah `vulkan_bridge_should_log_present_frame_samples_milestones_and_errors`: verifikasi helper murni `should_log_present_frame(frame: u64, rc: i32) -> bool` mengembalikan `true` untuk `frame == 1, 10, 60, 300, 600` atau `rc != 0`, dan `false` untuk `frame == 2, 11, 59, 61`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner -- user32_wvsprintf_a_parses user32_enum_display_settings_w_stops vulkan_bridge_should_log_present`
Expected: FAIL.

- [ ] **Step 3: Implementasikan seluruh perbaikan di `iocp_threadpool_api.rs`, `win64_api.rs`, `kernel32_wave3a.rs`, `scm_device_api.rs`, `user32_api.rs`, dan `vulkan_bridge.rs`**

- Pastikan tidak ada `#[allow(...)]`, `.unwrap()`, atau `.expect()` di crate inti.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` + `wayland-runner` dan Clippy workspace**

Run:
```bash
cargo test -p linux-host && \
cargo test -p wayland-runner && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/ crates/wayland-runner/
git commit -m "fix(m5-wave5c): clean Wave 4C ABI/lock/wvsprintfA minors and add vkQueuePresentKHR visual frame telemetry"
```

---

### Task 3: Fixture PE64 Wave 5C (`OpenProcessToken` + `Crypt*Hash*` NIST SHA-256 + `wvsprintfA` + `EnumDisplaySettingsW`) & E2E Test

**Files:**
- Create: `fixtures/windows-m5/advapi32_m5c.def`, `fixtures/windows-m5/user32_m5c.def`, `fixtures/windows-m5/wave5c_token_crypto_format_test.c`
- Modify: `fixtures/windows-m5/build_m5_fixtures.sh` (tambahkan build `wave5c_token_crypto_format_test.exe`)
- Modify: `crates/executable-runner/tests/end_to_end.rs` (tambah `wave_five_c_token_crypto_wvsprintf_and_display_enum_pass_e2e`)

**Interfaces:**
- Consumes: Task 1 (`OpenProcessToken`, `GetTokenInformation`, `CloseHandle`, `CryptAcquireContextW`, `CryptCreateHash`, `CryptHashData`, `CryptGetHashParam`, `CryptDestroyHash`, `CryptReleaseContext`), Task 2 (`wvsprintfA` modifiers, `EnumDisplaySettingsW`)
- Produces:
  - `fixtures/windows-m5/build/wave5c_token_crypto_format_test.exe` + E2E test yang membuktikan seluruh jalur nyata lewat `win64-wayland-runner` (`OpenSslCryptoProvider` nyata).

- [ ] **Step 1: Buat `.def`, `wave5c_token_crypto_format_test.c`, perbarui `build_m5_fixtures.sh`, dan bangun fixture**

Run: `bash fixtures/windows-m5/build_m5_fixtures.sh`
Expected: `wave5c_token_crypto_format_test.exe` terbangun bersih.

- [ ] **Step 2: Tambahkan E2E test `wave_five_c_token_crypto_wvsprintf_and_display_enum_pass_e2e` di `crates/executable-runner/tests/end_to_end.rs`**

- Verifikasi exit `0` dan stdout memuat `TOKEN_OK=1`, `LEGACY_SHA256_OK=1`, `WVSPRINTF_OK=1`, `DISPLAY_ENUM_OK=1`, `PASS: wave5c-complete`.

- [ ] **Step 3: Build release workspace, jalankan seluruh test workspace & Clippy**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: 100% PASS, 0 warning.

- [ ] **Step 4: Commit Task 3**

```bash
git add fixtures/windows-m5/ crates/executable-runner/tests/end_to_end.rs
git commit -m "test(m5-wave5c): add E2E fixture for OpenProcessToken, legacy CryptoAPI SHA-256, wvsprintfA, and EnumDisplaySettingsW"
```

---

### Task 4: Eksekusi Pendekatan 1 — Iterasi Uji Live `StarRail.exe` (15s → 60s → Visual DX11 Wayland & `mhypbase.dll`)

**Files:**
- Modify: berkas di `crates/linux-host/` atau `crates/wayland-runner/` sesuai temuan empiris nyata (hanya bila uji live menemukan crash, deadlock, `[PROC-MISS]`, atau stub pemblokir; setiap perbaikan WAJIB TDD RED→GREEN)

**Interfaces:**
- Consumes: Task 1–3, `target/release/win64-wayland-runner`, lantai simbol `0 missing` OS (Wave 5A+5B), DXVK v3.2.1 (`dxgi.dll`, `d3d11.dll`), `/mnt/SSD_Data/GAME/HSR/StarRail.exe`
- Produces:
  - Bukti empiris uji live 15s → 60s (dan capture visual `spectacle` bila jendela Wayland muncul) dengan konfigurasi standar Spec M5:
    ```bash
    WIN64_PREFIX=/tmp/hsr_m5c_prefix \
    WIN64_PARENT_PROCESS=steam.exe \
    BLOCK_FIRST_REQ=1 \
    STUB_WINTRUST=1 \
    timeout 15s ./target/release/win64-wayland-runner run \
      --driver-mode=safe \
      --drive=D=/mnt/SSD_Data/GAME/HSR \
      --trace-loader \
      /mnt/SSD_Data/GAME/HSR/StarRail.exe
    ```
  - Perbaikan terarah berbasis TDD atas bloker runtime nyata hingga `StarRail.exe` mempresentasikan frame DX11 (`[VISUAL] vkQueuePresentKHR frame=#N (rc=0)`) dan menembus ke `mhypbase.dll` / layar judul / login — atau berhenti jujur dengan dokumentasi batas keras 1A (`TEB↔KPCR`/`SIGILL`/struktur kernel internal) / multi-process CEF bila terpicu.

- [ ] **Step 1: Siapkan prefix bersih `/tmp/hsr_m5c_prefix` dengan DXVK v3.2.1 (`dxgi.dll`, `d3d11.dll`) dan jalankan uji live 15 detik pertama**

- Catat exit code (`RC`), baris `[VISUAL]`, `[CRASH]`, `[MISSING]`, `[PROC-MISS]`, `[SCM]`, `[DEVIO]`, `[STUB]`, `[MSGBOX]`, dan log Unity.
- Pastikan tidak ada proses anak / zombie tertinggal sesudah timeout (`pgrep -fa "win64-|StarRail|ZFGameBrowser"`).

- [ ] **Step 2: Loop diagnosis & perbaikan TDD (hingga 4 iterasi fokus bila masih ada bloker dapat-diperbaiki)**

- Untuk setiap bloker runtime nyata yang ditemukan pada log 15s/60s:
  1. Tulis unit test reproduksi yang gagal (RED).
  2. Implementasikan perbaikan minimal yang mematuhi `AGENTS.md` (GREEN).
  3. Verifikasi `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`.
  4. Bangun `--release` dan uji ulang `StarRail.exe` 15s (lalu naik ke 60s jika 15s bersih).
  5. Commit setiap perbaikan empiris secara terpisah dengan pesan commit deskriptif.

- [ ] **Step 3: Verifikasi visual Wayland (60s) & kebersihan lingkungan**

- Jika jendela Wayland DX11 tampil (`[VISUAL] vkQueuePresentKHR frame=#N (rc=0)`), ambil screenshot non-interaktif lewat `spectacle -b -n -o <artifact_dir>/hsr_m5c_visual.png` selama proses berjalan, inspeksi hasilnya memakai `read_file`, dan catat bukti faktualnya.
- Hentikan proses uji secara bersih, pastikan **0 proses zombie**, dan hapus `/tmp/hsr_m5c_prefix` serta file log sementara di `/tmp/hsr_m5c*` (Review Focus #5).

---

### Task 5: Gerbang Kualitas Penuh, Miri, Audit `AGENTS.md`, Laporan Wave 5C, & Final Review `pro`

**Files:**
- Create: `docs/superpowers/reports/2026-12-29-milestone5-wave5c-report.md`

**Interfaces:**
- Consumes: Task 1–4 (`5fc1751..HEAD`)
- Produces:
  - Bukti verifikasi segar penuh: `cargo build --release --workspace`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +nightly miri test -p portable-executable -p windows-runtime` (bila ada perubahan di 2 crate inti; atau konfirmasi 0 diff pada keduanya + re-verify), `readelf -d target/release/win64-runner`, audit statis `AGENTS.md`, dan 0 zombie.
  - Laporan Wave 5C faktual & jujur (termasuk hasil visual Wayland, jejak `mhypbase.dll`, evaluasi Keputusan 1A, dan panduan sesi login interaktif bersama user bila layar judul/login tercapai).
  - Final whole-branch review `pro` atas `5fc1751..HEAD` + 1 fix pass TDD bila ada temuan Critical/Important.

- [ ] **Step 1: Jalankan gerbang verifikasi penuh & audit statis `AGENTS.md`**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo clippy --workspace --all-targets -- -D warnings && \
readelf -d target/release/win64-runner | head -n 10
```
Jika ada perubahan di `crates/portable-executable/` atau `crates/windows-runtime/`, jalankan juga:
```bash
cargo +nightly miri test -p portable-executable -p windows-runtime
```
Verifikasi audit statis: `0` `#[allow]`, `0` `.unwrap()`/`.expect()` di 4 crate inti, `0` kebocoran `dolphin`/`shadow`, `0` header copyright hilang, `0` zombie.

- [ ] **Step 2: Tulis laporan Wave 5C & commit rencana + laporan**

```bash
git add docs/superpowers/plans/2026-12-29-milestone5-wave5c-visual-wayland-live-hsr.md docs/superpowers/reports/2026-12-29-milestone5-wave5c-report.md
git commit -m "docs(m5-wave5c): record Wave 5C live StarRail.exe visual Wayland verification report"
```

- [ ] **Step 3: Bangun review package `5fc1751..HEAD`, kirim ke reviewer independen `pro`, dan eksekusi 1 fix pass TDD untuk seluruh Critical/Important**
