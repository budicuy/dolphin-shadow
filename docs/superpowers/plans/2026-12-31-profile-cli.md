# CLI `dolphin-shadow` & Sistem Profil Eksternal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengubah binary publik menjadi `dolphin-shadow` dengan sintaks singkat `dolphin-shadow PROFILE=zzz NamaGame.exe` (termasuk env `PROFILE`, `WINEPREFIX`, `STEAM_COMPAT_DATA_PATH`, fallback `match_exe`, default `ThinPrefix`, dan proteksi anti-loop proses anak) berbasis file eksternal `profiles/<id>.conf`.

**Architecture:** Menambahkan modul `crates/wayland-runner/src/profile.rs` (nol dependency eksternal baru) untuk mem-parse dan menyelesaikan file konfigurasi key-value `profiles/<id>.conf` di luar `crates/`, memperluas parser argumen dan resolusi prefix/shim di `crates/wayland-runner/src/{cli.rs,main.rs}` dengan hierarki `CLI > Env > Profile > Default`, serta memblokir re-evaluasi profil pada proses anak PE di `crates/wayland-runner/src/backend/process/spawner.rs`.

**Tech Stack:** Rust (edition 2024, zero new external crates beyond `smallvec`), Wayland/Vulkan host runner (`crates/wayland-runner`), E2E test suite (`crates/executable-runner`), clean-room PE64 `steam.exe` shim (`tools/steam-shim`).

**Spec:** `docs/superpowers/specs/2026-12-31-profile-cli-design.md`

## Global Constraints

- Setiap file `.rs` wajib diawali baris pertama persis: `// Copyright (c) budicuy by dolphin developer 2026`.
- Nol `#[allow(...)]`, nol `.unwrap()` / `.expect()` di kode produksi maupun unit test (`clippy --workspace --all-targets -- -D warnings` wajib nol warning).
- `#![no_std]` pada 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tidak berubah; Miri pada `portable-executable` dan `windows-runtime` wajib 0 UB / 0 leak.
- Revisi `AGENTS.md` §2 (Opsi 1): nama binary publik `dolphin-shadow` diizinkan pada `crates/wayland-runner/Cargo.toml`, teks `USAGE` CLI, path XDG default, dan lookup path binary di E2E test; nama crate, modul, tipe, fungsi, dan variabel internal tetap bebas dari kata `dolphin`/`shadow`.
- Dilarang menaruh nama judul game di dalam `crates/` (`AGENTS.md` §10); seluruh definisi game berada di file eksternal `profiles/<id>.conf`.
- Batas ukuran file `.rs`: soft target `<= 600` baris, hard cap `<= 1.000` baris produksi dan `<= 1.200` baris total.
- Wajib komentar Linux kernel-doc pada item publik dan fungsi internal non-trivial.
- Jangan memodifikasi `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`, `/mnt/SSD_Data/GAME/HSR/`, `/mnt/SSD_Data/GAME/ZZZ/`, maupun `/tmp/hsr_live/user_registry.bin` (SHA-256: `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`).

## Review Focus

- **Input `PROFILE` tidak valid / path traversal** (mis. `PROFILE=..`, `PROFILE=zzz;rm`, `PROFILE=""`, atau path eksplisit tidak ditemukan): wajib gagal dengan pesan error jelas (exit code 2), tidak pernah mengakses direktori tak terduga atau diam-diam jatuh ke `match_exe` (dipin di Task 2 & Task 3).
- **Path executable mengandung `=` atau `FOO=bar.exe`** (mis. `dolphin-shadow /games/Game=1.exe` atau `dolphin-shadow -- PROFILE=foo.exe`): hanya whitelist `PROFILE=` dan `PREFIX=` sebelum `<exe>` / `--` yang diperlakukan sebagai opsi runner; path game mengandung `=` tetap diperlakukan sebagai `<exe>` (dipin di Task 3).
- **Infinite `steam.exe` shim loop / re-aplikasi profil pada proses anak PE** (mis. `PROFILE=zzz dolphin-shadow ZenlessZoneZero.exe` → `steam.exe` → `ZenlessZoneZero.exe` → `ZFGameBrowser.exe`): proses anak wajib menerima `--no-profile` dan menghapus env `PROFILE` & `WIN64_USE_STEAM_SHIM` sehingga tidak pernah memuat ulang profil (dipin di Task 3).
- **Duplikasi `default_args` saat pengguna sudah mengoper argumen yang sama** (mis. `dolphin-shadow PROFILE=zzz ZenlessZoneZero.exe -force-d3d11 -screen-width 1280`): `-force-d3d11` tidak boleh muncul dua kali dan argumen tambahan pengguna wajib dipertahankan (dipin di Task 3).
- **Line ending CRLF (`\r\n`), file non-`.conf` di direktori profil, dan urutan deterministik `match_exe`**: parser `.conf` wajib bersih terhadap `\r\n`, komentar `#`, serta pemindaian `match_exe` hanya membaca berkas berakhiran `.conf` dalam urutan nama terurut (dipin di Task 2).

---

### Task 1: Revisi `AGENTS.md` §2 & Rename Binary Publik ke `dolphin-shadow`

**Files:**
- Modify: `AGENTS.md:6-13`
- Modify: `crates/wayland-runner/Cargo.toml:6-9`
- Modify: `crates/wayland-runner/src/cli.rs:12`
- Modify: `crates/wayland-runner/src/main.rs:2,21`
- Modify: `crates/executable-runner/tests/e2e_cli_inspect.rs:292`
- Modify: `crates/executable-runner/tests/e2e_process_ipc_net.rs:10,50,80,101,126,173,231`
- Modify: `crates/executable-runner/tests/e2e_plugins_compat.rs:14,101,255,357`

**Interfaces:**
- Consumes: none.
- Produces: Binary release/debug bernama `dolphin-shadow` di `target/{debug,release}/dolphin-shadow` dan aturan `AGENTS.md` §2 yang secara eksplisit mengizinkan nama binary publik tersebut.

- [ ] **Step 1: Perbarui pengecualian penamaan di `AGENTS.md` §2**

Edit `AGENTS.md` baris 7–13 agar pengecualian resmi mencakup:
- nama folder root repositori,
- baris header copyright resmi, dan
- nama binary publik `dolphin-shadow` pada `crates/wayland-runner/Cargo.toml`, teks `USAGE` CLI, path XDG default, serta path lookup binary pada integration/E2E test.
Tegaskan bahwa nama crate, modul, tipe, fungsi, dan variabel internal tetap dilarang mengandung `dolphin`/`shadow`.

- [ ] **Step 2: Ubah nama binary di `crates/wayland-runner/Cargo.toml`, `USAGE`, dan 3 file E2E test**

- Di `crates/wayland-runner/Cargo.toml`: ubah `name = "win64-wayland-runner"` menjadi `name = "dolphin-shadow"`.
- Di `crates/wayland-runner/src/cli.rs` dan `crates/wayland-runner/src/main.rs`: perbarui nama perintah di `USAGE` menjadi `dolphin-shadow` (dan doc comment `main.rs` baris 2).
- Di `crates/executable-runner/tests/{e2e_cli_inspect.rs,e2e_process_ipc_net.rs,e2e_plugins_compat.rs}`: ubah seluruh `"target/release/win64-wayland-runner"` menjadi `"target/release/dolphin-shadow"`.

- [ ] **Step 3: Verifikasi build release, clippy, dan E2E test**

Run:
```bash
cargo build --release -p wayland-runner && test -x target/release/dolphin-shadow && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p executable-runner
```
Expected: `target/release/dolphin-shadow` terbentuk, clippy 0 warning, seluruh E2E test `executable-runner` PASS.

- [ ] **Step 4: Commit Task 1**

```bash
git add AGENTS.md crates/wayland-runner/Cargo.toml crates/wayland-runner/src/cli.rs crates/wayland-runner/src/main.rs crates/executable-runner/tests/e2e_cli_inspect.rs crates/executable-runner/tests/e2e_process_ipc_net.rs crates/executable-runner/tests/e2e_plugins_compat.rs
git commit -m "build(cli): rename public runner binary to dolphin-shadow per AGENTS.md"
```

---

### Task 2: Modul Parser & Resolver Profil Eksternal (`profile.rs`) + `profiles/{zzz,hsr}.conf`

**Files:**
- Create: `crates/wayland-runner/src/profile.rs`
- Create: `profiles/zzz.conf`
- Create: `profiles/hsr.conf`
- Modify: `crates/wayland-runner/src/main.rs:4-6` (deklarasi `mod profile;`)

**Interfaces:**
- Consumes: `windows_runtime::core::compat_config::{DriverMode, parse_driver_mode}`.
- Produces (di `crate::profile`):
  - `pub(crate) struct ProfileConfig`:
    - `pub(crate) profile_id: Option<String>`
    - `pub(crate) match_exe: Vec<String>`
    - `pub(crate) use_steam_shim: Option<bool>`
    - `pub(crate) emulate_parent_process: Option<String>`
    - `pub(crate) block_first_net_req: Option<bool>`
    - `pub(crate) stub_wintrust: Option<bool>`
    - `pub(crate) compat_builtin_dos_stub: Option<bool>`
    - `pub(crate) driver_mode: Option<DriverMode>`
    - `pub(crate) default_args: Vec<String>`
  - `pub(crate) fn is_valid_profile_id(id: &str) -> bool`
  - `pub(crate) fn parse_profile_conf(text: &str) -> Result<ProfileConfig, String>`
  - `pub(crate) fn profile_search_dirs(xdg_config_home: Option<&str>, home: Option<&str>, exe_dir: Option<&Path>, cwd: Option<&Path>) -> Vec<PathBuf>`
  - `pub(crate) fn resolve_explicit_profile(spec: &str, search_dirs: &[PathBuf]) -> Result<ProfileConfig, String>`
  - `pub(crate) fn find_matching_profile_by_exe(exe_path: &str, search_dirs: &[PathBuf]) -> Result<Option<ProfileConfig>, String>`

- [ ] **Step 1: Buat kerangka `crates/wayland-runner/src/profile.rs` dengan unit test yang gagal terlebih dahulu (RED)**

Tambahkan `mod profile;` di `crates/wayland-runner/src/main.rs`, dan tulis 6 unit test di `crates/wayland-runner/src/profile.rs` yang menguji:
1. `profile_parse_conf_parses_all_keys_comments_crlf_and_quoted_args`: mem-parse semua key (`match_exe`, `use_steam_shim`, `emulate_parent_process`, `block_first_net_req`, `stub_wintrust`, `compat_builtin_dos_stub`, `driver_mode`, `default_args`) dengan `\r\n`, baris kosong, komentar `#`, dan argumen berkuotasi.
2. `profile_parse_conf_rejects_unknown_key_missing_equals_and_bad_bool`: memastikan key tak dikenal, baris tanpa `=`, boolean selain `true`/`false`, dan `driver_mode` rusak mengembalikan `Err` dengan nomor baris.
3. `profile_id_validation_rejects_traversal_and_special_chars`: memastikan `"zzz"`, `"hsr_2"`, `"game-1"` valid; `""`, `".."`, `"../etc/passwd"`, `"a/b"`, `"a\\b"`, `"zzz;rm"`, `"a.b"` ditolak oleh `is_valid_profile_id`.
4. `profile_search_dirs_preserves_xdg_exe_repo_cwd_priority`: memastikan urutan:
   1) `${XDG_CONFIG_HOME}/dolphin-shadow/profiles` (atau `$HOME/.config/dolphin-shadow/profiles`),
   2) `<exe_dir>/profiles`,
   3) `<exe_dir>/../../profiles`,
   4) `<cwd>/profiles`.
5. `profile_explicit_resolve_prefers_higher_priority_dir_and_supports_explicit_path`: membuat 2 dir sementara di `temp_dir`, memverifikasi dir prioritas lebih tinggi menang, path eksplisit (`/tmp/.../custom.conf`) berhasil dibaca, dan ID/path yang tidak ada atau tidak valid mengembalikan `Err` (tidak diam-diam `Ok`).
6. `profile_match_exe_matches_windows_and_linux_basenames_ignores_non_conf_and_is_sorted`: memverifikasi `match_exe` cocok case-insensitive untuk `"D:\\Dir\\SampleApp.exe"` dan `"/mnt/games/sampleapp.exe"`, melewati file `README.md` / non-`.conf`, dan memilih secara deterministik berdasarkan urutan dir prioritas lalu urutan nama file.

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner profile::tests -- --test-threads=1`
Expected: FAIL (belum diimplementasikan / stub).

- [ ] **Step 3: Implementasikan `crates/wayland-runner/src/profile.rs` dan buat `profiles/zzz.conf` & `profiles/hsr.conf`**

- Implementasikan keenam fungsi publik `pub(crate)` di `crates/wayland-runner/src/profile.rs` dengan dokumentasi kernel-doc, nol `.unwrap()`/`.expect()`, dan nol dependency eksternal baru:
  - `parse_profile_conf`: strip `\r`, trim whitespace, skip baris kosong atau yang dimulai `#`, pecah pada `=` pertama, trim key & value, dukung pemisahan `match_exe` berbasis `,` dan tokenisasi `default_args` sederhana berbasis whitespace + kutip ganda `"..."`.
  - `resolve_explicit_profile`: jika `spec.trim()` kosong → `Err`; jika `spec.contains('/') || spec.ends_with(".conf")` baca langsung sebagai path file eksplisit (`profile_id` diambil dari file stem jika valid); selain itu validasi `is_valid_profile_id(spec)` lalu cari `<dir>/<spec>.conf` di `search_dirs` secara berurutan, set `profile_id = Some(spec.to_string())`.
  - `find_matching_profile_by_exe`: ekstrak basename setelah `/` maupun `\`, iterasi `search_dirs`, baca entri `.conf` yang diurutkan leksikografis, kembalikan profil pertama yang `match_exe` cocok `eq_ignore_ascii_case`.
- Buat `profiles/zzz.conf`:
  ```ini
  # Profil bawaan untuk Zenless Zone Zero (mode DX11)
  match_exe = ZenlessZoneZero.exe
  use_steam_shim = true
  stub_wintrust = true
  compat_builtin_dos_stub = true
  default_args = -force-d3d11
  ```
- Buat `profiles/hsr.conf`:
  ```ini
  # Profil bawaan untuk Honkai: Star Rail
  match_exe = StarRail.exe
  emulate_parent_process = steam.exe
  block_first_net_req = true
  stub_wintrust = true
  ```
- Tambahkan 1 unit test tambahan `profile_repo_shipped_conf_files_parse_cleanly` yang membaca `profiles/*.conf` dari `CARGO_MANIFEST_DIR/../../profiles` secara generik (tanpa menyebut nama game di `crates/`) dan memastikan seluruh file `.conf` di folder `profiles/` lulus `parse_profile_conf`.

- [ ] **Step 4: Jalankan unit test & clippy untuk memverifikasi GREEN**

Run: `cargo test -p wayland-runner profile::tests -- --test-threads=1 && cargo clippy -p wayland-runner --all-targets -- -D warnings`
Expected: seluruh test `profile::tests` PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/wayland-runner/src/profile.rs crates/wayland-runner/src/main.rs profiles/zzz.conf profiles/hsr.conf
git commit -m "feat(wayland-runner): add zero-dep external profile parser and zzz/hsr profiles"
```

---

### Task 3: Direct-Run CLI, `PROFILE=`/`PREFIX=`, Env Proton, Default `ThinPrefix`, & Anti-Loop Child Spawner

**Files:**
- Modify: `crates/wayland-runner/src/cli.rs`
- Modify: `crates/wayland-runner/src/backend/process/spawner.rs:83-106,200-210,759-776`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `crate::profile::{ProfileConfig, profile_search_dirs, resolve_explicit_profile, find_matching_profile_by_exe}`.
- Produces:
  - Di `crates/wayland-runner/src/cli.rs`:
    - `ParsedRunArgs` diperluas dengan field:
      - `pub(crate) profile_spec: Option<String>`
      - `pub(crate) no_profile: bool`
    - `pub(crate) fn parse_run_args(args: &[String]) -> Result<ParsedRunArgs, String>` menerima baik `["run", ...]` maupun direct-run `["PROFILE=zzz", "Game.exe", ...]` (dimulai dari `idx = 1` bila `args.first() == Some("run")`, selain itu `idx = 0`), mengenali whitelist `PROFILE=<val>` dan `PREFIX=<dir>` serta `--profile=<val>` dan `--no-profile` sebelum `<exe>` / `--`.
    - `pub(crate) fn resolve_prefix_path(cli_prefix: Option<&str>, win64_prefix: Option<&str>, wineprefix: Option<&str>, steam_compat_data_path: Option<&str>, needs_default_thin_prefix: bool, profile_id: Option<&str>, xdg_data_home: Option<&str>, home: Option<&str>) -> Option<String>`
    - `pub(crate) fn merge_default_guest_args(profile_default_args: &[String], user_guest_args: &[String]) -> Vec<String>`
    - `pub(crate) fn resolve_steam_shim_candidates(explicit_path: Option<&str>, runner_exe_dir: Option<&Path>, prefix_dest: &str) -> Vec<PathBuf>`
  - Di `crates/wayland-runner/src/backend/process/spawner.rs`:
    - `build_pe_child_launch_spec` selalu menyisipkan `"--no-profile"` sebelum forwarded/one-hop args.
    - `apply_child_pe_env` selalu memanggil `cmd.env_remove("PROFILE");`.

- [ ] **Step 1: Tulis unit test gagal terlebih dahulu (RED) di `cli.rs` dan `spawner.rs`**

Tambahkan unit test di `crates/wayland-runner/src/cli.rs`:
1. `cli_direct_run_parses_profile_prefix_kv_and_preserves_exe_with_equals`:
   - `["PROFILE=demo", "PREFIX=/tmp/p", "Game.exe", "-w"]` → `profile_spec = Some("demo")`, `prefix_override = Some("/tmp/p")`, `exe_path = "Game.exe"`, `guest_args = ["-w"]`, dan `forwarded_flags` berisi `"--prefix=/tmp/p"` (tidak meneruskan `PROFILE=...`).
   - `["/games/Game=1.exe", "-a"]` → `exe_path = "/games/Game=1.exe"`, `guest_args = ["-a"]`.
   - `["--", "PROFILE=not_a_flag.exe"]` → `exe_path = "PROFILE=not_a_flag.exe"`, `profile_spec = None`.
   - `["PROFILE="]` dan `["PREFIX="]` → `Err`.
2. `cli_resolve_prefix_path_supports_proton_envs_default_thin_and_preserves_flat_legacy`:
   - Prioritas: `cli_prefix > WIN64_PREFIX > WINEPREFIX > STEAM_COMPAT_DATA_PATH (<dir>/pfx) > default ThinPrefix`.
   - `STEAM_COMPAT_DATA_PATH = Some("/mnt/compat")` → `Some("/mnt/compat/pfx")`.
   - `needs_default_thin_prefix = true`, `profile_id = Some("demo")`, `xdg_data_home = Some("/home/u/.local/share")` → `Some("/home/u/.local/share/dolphin-shadow/prefixes/demo")`.
   - `needs_default_thin_prefix = false` dan semua sumber `None` → `None` (mempertahankan `FlatLegacy`).
3. `cli_merge_default_guest_args_appends_missing_without_duplicating_user_args`:
   - `profile_default_args = ["-force-d3d11"]`, `user_guest_args = ["-screen-width", "1280"]` → `["-force-d3d11", "-screen-width", "1280"]` (atau `user` + missing default tanpa duplikasi — tentukan: `user_guest_args` dipertahankan, setiap arg default yang belum ada di `user_guest_args` secara case-insensitive ditambahkan di awal atau akhir; pilih: pertahankan `user_guest_args`, tambahkan default yang belum ada di akhir sehingga urutan argumen user tetap stabil).
   - `profile_default_args = ["-force-d3d11"]`, `user_guest_args = ["-force-d3d11", "-popupwindow"]` → tepat 1 kemunculan `-force-d3d11` + `"-popupwindow"`.
4. `cli_steam_shim_candidates_include_runner_dir_and_repo_build_dir`:
   - Dengan `runner_exe_dir = Some("/repo/target/release")` → kandidat mencakup `/repo/target/release/steam.exe` dan `/repo/tools/steam-shim/build/steam.exe` sebelum `tools/steam-shim/build/steam.exe`.

Tambahkan unit test di `crates/wayland-runner/src/backend/process/spawner.rs`:
5. `spawner_child_pe_spec_includes_no_profile_and_strips_profile_env`:
   - `build_pe_child_launch_spec(...)` menyertakan `"--no-profile"` sebelum `"--"`.
   - `apply_child_pe_env(&mut cmd, &spec)` menyertakan `PROFILE` di daftar `env_remove`.

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner -- --test-threads=1`
Expected: FAIL pada 5 test baru.

- [ ] **Step 3: Implementasikan perubahan di `cli.rs`, `spawner.rs`, dan `main.rs`**

- Di `crates/wayland-runner/src/cli.rs`:
  - Perluas `ParsedRunArgs` (`profile_spec`, `no_profile`), perbarui `parse_run_args` mendukung direct-run (`idx = if args.first().map(String::as_str) == Some("run") { 1 } else { 0 }`), whitelist `PROFILE=` / `PREFIX=`, `--profile=` / `--no-profile` (tidak meneruskan `--profile=` maupun `--no-profile` via `forwarded_flags` karena `spawner.rs` selalu menambahkan `--no-profile` eksplisit).
  - Implementasikan `resolve_prefix_path`, `merge_default_guest_args`, dan `resolve_steam_shim_candidates` beserta kernel-doc.
  - Periksa batas ukuran `cli.rs` (pastikan total `<= 1.200` baris dan produksi `<= 1.000` baris; jika perlu, jaga tetap ringkas di bawah 750 baris).
- Di `crates/wayland-runner/src/backend/process/spawner.rs`:
  - Tambahkan `args.push("--no-profile".to_string());` tepat setelah `args.push("run".to_string());` di `build_pe_child_launch_spec`.
  - Tambahkan `cmd.env_remove("PROFILE");` di `apply_child_pe_env`.
- Di `crates/wayland-runner/src/main.rs`:
  - Perbarui dispatch `run_cli`:
    - `"--wayland-check"` → sama seperti sebelumnya.
    - `"inspect"` → sama seperti sebelumnya.
    - `"--help" | "-h"` → cetak `USAGE` ke stdout dan kembalikan `Ok(0)`.
    - `"run"` atau argumen pertama lainnya → masuk alur eksekusi `run_executable(&args)`.
  - Di alur eksekusi:
    1. Parse argumen lewat `cli::parse_run_args(&args)?`.
    2. Jika `!parsed.no_profile`: tentukan `profile_spec` (`parsed.profile_spec` > env `PROFILE`). Bangun `search_dirs` lewat `profile::profile_search_dirs(...)`. Jika `profile_spec` ada → `profile::resolve_explicit_profile(...)` (gagal dengan `Err` jika tidak ditemukan/tidak valid). Jika `None` → `profile::find_matching_profile_by_exe(&parsed.exe_path, &search_dirs)?`.
    3. Gabungkan setiap opsi dengan urutan ketat `CLI > Env > Profile > Default`:
       - `use_steam_shim`: CLI `--use-steam-shim` > env `WIN64_USE_STEAM_SHIM` (`"1"`/`"0"`) > `profile.use_steam_shim` > `false`.
       - `parent_proc`: CLI `--emulate-parent-process` > env `WIN64_PARENT_PROCESS` > `profile.emulate_parent_process` > `None`.
       - `block_first_net`: CLI `--block-first-net-req` > env `BLOCK_FIRST_REQ` (`"1"`/`"0"`) > `profile.block_first_net_req` > `false`.
       - `stub_wintrust`: CLI `--stub-wintrust` > env `STUB_WINTRUST` (`"1"`/`"0"`) > `profile.stub_wintrust` > `false` (push `"--stub-wintrust"` ke `forwarded_flags` bila aktif dan belum ada).
       - `compat_builtin_dos_stub`: CLI `--compat-builtin-dos-stub` > env `COMPAT_BUILTIN_DOS_STUB` (`"1"`/`"0"`) > `profile.compat_builtin_dos_stub` > `false` (push `"--compat-builtin-dos-stub"` ke `forwarded_flags` bila aktif dan belum ada).
       - `driver_mode`: CLI `--driver-mode` > env `WIN64_DRIVER_MODE` > `profile.driver_mode` > `DriverMode::Safe` (push `"--driver-mode=..."` ke `forwarded_flags` bila non-default/aktif dan belum ada).
       - `guest_args`: `cli::merge_default_guest_args(&profile.default_args, &parsed.guest_args)`.
    4. Selesaikan prefix lewat `cli::resolve_prefix_path(...)` dengan `needs_default_thin_prefix = active_profile.is_some() || use_steam_shim`. Pastikan `--prefix=<pfx>` masuk ke `forwarded_flags` (dan direktori prefix dibuat `create_dir_all` bila berasal dari default XDG/env).
    5. Gunakan `cli::resolve_steam_shim_candidates(...)` saat `use_steam_shim == true`.

- [ ] **Step 4: Jalankan seluruh test `wayland-runner` & clippy untuk memverifikasi GREEN**

Run: `cargo test -p wayland-runner -- --test-threads=1 && cargo clippy --workspace --all-targets -- -D warnings`
Expected: seluruh test PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/wayland-runner/src/cli.rs crates/wayland-runner/src/main.rs crates/wayland-runner/src/backend/process/spawner.rs
git commit -m "feat(wayland-runner): support direct-run PROFILE= syntax, Proton envs, default prefix, and anti-loop child flag"
```

---

### Task 4: Gerbang Verifikasi Penuh (Unit, Clippy, Miri, & Uji Live ZZZ + HSR dengan `dolphin-shadow PROFILE=...`)

**Files:**
- Verify only (tidak mengubah file sumber kecuali ditemukan kegagalan yang perlu perbaikan TDD).

**Interfaces:**
- Consumes: Release binary `target/release/dolphin-shadow`, `tools/steam-shim/build/steam.exe`, `profiles/zzz.conf`, `profiles/hsr.conf`.
- Produces: Bukti verifikasi segar untuk seluruh test suite, Miri, clippy, dan 2 uji live (`PROFILE=zzz` dan `PROFILE=hsr`) beserta bukti screenshot visual dan cek integritas `/tmp/hsr_live/user_registry.bin`.

- [ ] **Step 1: Build release binary & `steam.exe` shim + jalankan full workspace tests, clippy, dan Miri**

Run:
```bash
bash tools/steam-shim/build.sh \
  && cargo build --release -p wayland-runner \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo test -p portable-executable -p windows-runtime -p linux-host -p executable-runner \
  && cargo test -p wayland-runner -- --test-threads=1 \
  && cargo +nightly miri test -p portable-executable -p windows-runtime
```
Expected: 0 warnings, semua test workspace PASS, Miri 0 UB / 0 leak.

- [ ] **Step 2: Uji live ZZZ v3.4.0 dengan sintaks baru `dolphin-shadow PREFIX=... PROFILE=zzz ...` (prefix terisolasi `/tmp/verify_profile_zzz`)**

- Salin hanya `d3d11.dll` & `dxgi.dll` ke `/tmp/verify_profile_zzz/drive_c/windows/system32/` (jangan sentuh `/tmp/hsr_live/user_registry.bin` atau folder game).
- Jalankan dari CWD `/tmp` (menguji resolusi `profiles/` dan `steam.exe` di luar repo root!):
  ```bash
  WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
    /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/target/release/dolphin-shadow \
    PREFIX=/tmp/verify_profile_zzz PROFILE=zzz \
    /mnt/SSD_Data/GAME/ZZZ/ZenlessZoneZero.exe < /dev/null
  ```
- Verifikasi: `scm=0`, `crash=0`, `miss=0`, `vkQueuePresentKHR` aktif, `LoginManager` muncul, tidak ada infinite `steam.exe` loop, ambil screenshot via `/usr/bin/spectacle` dan inspeksi visual dengan `read_file`.

- [ ] **Step 3: Uji live HSR v4.8.0 dengan sintaks baru `dolphin-shadow PREFIX=... PROFILE=hsr ...` (prefix terisolasi `/tmp/verify_profile_hsr`)**

- Salin hanya `d3d11.dll` & `dxgi.dll` ke `/tmp/verify_profile_hsr/drive_c/windows/system32/`.
- Jalankan dari CWD `/tmp`:
  ```bash
  WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 \
    /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/target/release/dolphin-shadow \
    PREFIX=/tmp/verify_profile_hsr PROFILE=hsr \
    /mnt/SSD_Data/GAME/HSR/StarRail.exe < /dev/null
  ```
- Verifikasi: `crash=0` (termasuk `ZFGameBrowser.exe`), `miss=0`, `vkQueuePresentKHR` aktif, HoYoPass WebView/dialog muncul, ambil screenshot via `/usr/bin/spectacle` dan inspeksi visual dengan `read_file`.

- [ ] **Step 4: Verifikasi integritas & bersih-bersih direktori uji sementara**

Run:
```bash
rm -rf /tmp/verify_profile_zzz /tmp/verify_profile_hsr \
  && sha256sum /tmp/hsr_live/user_registry.bin \
  && git status -sb
```
Expected: SHA-256 `/tmp/hsr_live/user_registry.bin` tepat `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`, nol proses tersisa, working tree bersih.
