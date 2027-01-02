# Desain Singkat: CLI `dolphin-shadow` & Sistem Profil Eksternal (`PROFILE=<id>`)

**Tanggal:** 2026-12-31
**Status:** Menunggu persetujuan pengguna (sebelum membuat rencana & implementasi)

## 1. Tujuan & Alasan
Menyederhanakan cara pengguna publik menjalankan game dari 5–6 flag teknis manual menjadi satu perintah singkat:

```bash
dolphin-shadow PROFILE=zzz /path/to/ZenlessZoneZero.exe
# atau lewat env var standar Linux:
PROFILE=zzz dolphin-shadow /path/to/ZenlessZoneZero.exe
# atau otomatis via match_exe (bila PROFILE tidak diset):
dolphin-shadow /path/to/ZenlessZoneZero.exe
```

Sekaligus menyiapkan format profil data-driven di luar `crates/` agar penambahan game baru menjelang beta publik cukup menambah 1 file `profiles/<id>.conf` tanpa mengubah atau mengompilasi ulang kode Rust.

## 2. Tujuan, Non-Tujuan, & Anti-Tujuan
- **Goals:**
  - Nama binary publik `dolphin-shadow` dengan mode direct-run tanpa wajib mengetik subcommand `run`.
  - Mendukung `PROFILE=<id>` (argumen `KEY=VALUE` sebelum `<exe>`, flag `--profile=<id>`, atau env `PROFILE`), `PREFIX=<dir>`, serta env standar Proton (`WINEPREFIX`, `STEAM_COMPAT_DATA_PATH` → `<dir>/pfx`).
  - Parser profil `profiles/<id>.conf` berformat `key = value` tanpa dependency crate eksternal baru.
  - Fallback `match_exe` otomatis jika `PROFILE` tidak diisi, serta `--no-profile` untuk menonaktifkan profil (dan otomatis diteruskan ke child PE agar tidak terjadi infinite shim loop).
  - Default `ThinPrefix` otomatis (`${XDG_DATA_HOME:-$HOME/.local/share}/dolphin-shadow/prefixes/<profile-atau-default>`) saat profil/shim aktif dan pengguna tidak menentukan prefix.
  - Pencarian `steam.exe` & `profiles/` berbasis direktori binary (`current_exe().parent()`) agar dapat dijalankan dari working directory mana pun.
  - Kompatibilitas penuh dengan subcommand & flag lama (`run`, `inspect`, `--wayland-check`, semua flag `--*`, dan mode `FlatLegacy` untuk fixture uji tanpa prefix/profil).
- **Non-Goals (tahap terpisah):**
  - Auto-download / bundling DXVK (`d3d11.dll`, `dxgi.dll`) atau `vkd3d-proton`.
  - Perbaikan bug `k32_search_path_w` saat HSR memakai `--use-steam-shim` (HSR tetap memakai profil terbukti `emulate_parent_process = steam.exe` + `block_first_net_req = true` + `stub_wintrust = true`).
  - GUI launcher atau dukungan 32-bit WoW64.
- **Anti-Goals:**
  - Hardcode nama game di dalam `crates/` (melanggar `AGENTS.md` §10).
  - Regresi pada 594 unit/integration test atau pada layar login ZZZ v3.4.0 & HSR v4.8.0.
  - Infinite loop `steam.exe` atau propagasi `default_args` / `block_first_net_req` ke proses anak seperti `ZFGameBrowser.exe`.

## 3. Batasan & Perubahan Aturan (`AGENTS.md`)
- Revisi [AGENTS.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/AGENTS.md#L7-L13) §2 (**Opsi 1 disetujui pengguna**): memperbolehkan nama binary publik `dolphin-shadow` pada `crates/wayland-runner/Cargo.toml`, teks `USAGE` CLI, path XDG default, dan path lookup binary di E2E test. Nama crate, modul, tipe, fungsi, dan variabel internal tetap bebas dari kata `dolphin`/`shadow`.
- Seluruh aturan lain di `AGENTS.md` tetap ketat: `#![no_std]` di 4 crate inti, header baris-1, nol `#[allow(...)]`, nol `.unwrap()`/`.expect()`, `clippy --workspace --all-targets -- -D warnings`, Miri 0 UB/0 leak, dan batas ukuran file (`<= 600` soft / `<= 1000` prod / `<= 1200` total).

## 4. Pendekatan yang Dipertimbangkan
1. **Smart Defaults + env Proton saja (tanpa file profil):** Runner sangat kecil, tapi tidak bisa menangani quirk per-game yang sudah terbukti berbeda (HSR butuh `block_first_net_req` + `emulate_parent_process`, ZZZ butuh `use_steam_shim` + `compat_builtin_dos_stub` + `-force-d3d11`) tanpa launcher eksternal. Ditolak karena target rilis beta publik ingin langsung *plug-and-play* dari CLI.
2. **File profil eksternal `profiles/<id>.conf` (`key = value`, nol dependency baru) + `PROFILE=<id>` + fallback `match_exe` (Dipilih):** Ringan, nol dependency baru di `Cargo.toml`, nol nama game di `crates/`, mendukung sintaks singkat `dolphin-shadow PROFILE=zzz Game.exe` maupun otomatis lewat nama `.exe`.
3. **Format JSON/TOML dengan crate `serde`/`toml`:** Lebih ekspresif untuk struktur bersarang, tetapi menambah rantai dependency eksternal baru padahal workspace saat ini nol dependency selain `smallvec`. Ditolak untuk tahap ini (dapat dievolusikan nanti jika skema profil berkembang kompleks).

## 5. Rincian Desain

### 5.1 Sintaks CLI & Urutan Prioritas
- Mode yang didukung:
  - `dolphin-shadow --wayland-check`
  - `dolphin-shadow inspect <file>`
  - `dolphin-shadow [run] [KEY=VALUE | --flag ...] [--] <exe> [guest-args...]`
- `KEY=VALUE` yang dikenali sebelum `<exe>` (whitelist ketat):
  - `PROFILE=<id-atau-path>` (setara `--profile=<id-atau-path>`)
  - `PREFIX=<dir>` (setara `--prefix=<dir>`)
- Env var yang dikenali (prioritas di bawah CLI):
  - Profil: `PROFILE`
  - Prefix: `WIN64_PREFIX`, lalu `WINEPREFIX`, lalu `STEAM_COMPAT_DATA_PATH` (menjadi `<dir>/pfx`)
  - Flag lama tetap didukung (`WIN64_USE_STEAM_SHIM`, `WIN64_STEAM_SHIM_PATH`, `WIN64_PARENT_PROCESS`, `BLOCK_FIRST_REQ`, `STUB_WINTRUST`, `COMPAT_BUILTIN_DOS_STUB`, `WIN64_DRIVER_MODE`).
- Urutan prioritas (tertinggi ke terendah):
  1. Flag/argumen CLI eksplisit (`--flag`, `PROFILE=`, `PREFIX=`)
  2. Variabel environment user
  3. Nilai dari file profil (`profiles/<id>.conf`)
  4. Default bawaan runner

### 5.2 Format & Pencarian Profil (`crates/wayland-runner/src/profile.rs`)
- Validasi `<id>`: hanya `[a-zA-Z0-9_-]` (nol `..`, nol path separator). Jika nilai `PROFILE` mengandung `/` atau berakhiran `.conf`, diperlakukan sebagai path file eksplisit.
- Urutan pencarian untuk `<id>` (berhenti pada file pertama yang ada):
  1. `${XDG_CONFIG_HOME:-$HOME/.config}/dolphin-shadow/profiles/<id>.conf`
  2. `<dir_binary>/profiles/<id>.conf`
  3. `<dir_binary>/../../profiles/<id>.conf` (untuk `target/{debug,release}/dolphin-shadow`)
  4. `./profiles/<id>.conf`
- Jika `PROFILE` / `--profile` tidak diset dan `--no-profile` tidak aktif: pindai direktori pencarian (urutan prioritas sama) dan pilih profil pertama yang `match_exe` (case-insensitive ASCII) cocok dengan basename `<exe>`.
- Key yang didukung di `.conf` (baris kosong & `#` diabaikan; key tak dikenal menghasilkan error parse yang jelas):
  - `match_exe` (string, boleh dipisah koma untuk beberapa nama exe)
  - `use_steam_shim` (`true` | `false`)
  - `emulate_parent_process` (string, mis. `steam.exe`)
  - `block_first_net_req` (`true` | `false`)
  - `stub_wintrust` (`true` | `false`)
  - `compat_builtin_dos_stub` (`true` | `false`)
  - `driver_mode` (`safe` | `host`)
  - `default_args` (argumen guest default, hanya ditambahkan jika belum ada di `guest_args` user)
- File profil awal di root repo:
  - `profiles/zzz.conf`: `match_exe = ZenlessZoneZero.exe`, `use_steam_shim = true`, `stub_wintrust = true`, `compat_builtin_dos_stub = true`, `default_args = -force-d3d11`.
  - `profiles/hsr.conf`: `match_exe = StarRail.exe`, `emulate_parent_process = steam.exe`, `block_first_net_req = true`, `stub_wintrust = true`.

### 5.3 Default Prefix, `steam.exe`, & Propagasi Proses Anak
- **Default `ThinPrefix`:** Jika prefix belum ditentukan via CLI/env, namun profil aktif atau `use_steam_shim == true`, runner otomatis memakai `${XDG_DATA_HOME:-$HOME/.local/share}/dolphin-shadow/prefixes/<profile_id_atau_default>`. Bila tidak ada profil, tidak ada shim, dan tidak ada prefix eksplisit, tetap `PrefixMode::FlatLegacy` (menjaga seluruh fixture E2E test bebas efek samping disk).
- **Resolusi `steam.exe`:** Urutan pencarian diperluas mencakup `<dir_binary>/steam.exe` dan `<dir_binary>/../../tools/steam-shim/build/steam.exe` sebelum `tools/steam-shim/build/steam.exe`, sehingga jalan dari CWD mana pun.
- **Anti-Loop Proses Anak (`spawner.rs`):** `build_pe_child_launch_spec` selalu menyertakan `--no-profile` dan proses anak menghapus env `PROFILE` dan `WIN64_USE_STEAM_SHIM` sehingga proses anak (`ZenlessZoneZero.exe` di bawah `steam.exe`, maupun `ZFGameBrowser.exe` di bawah `StarRail.exe`) tidak pernah memuat ulang profil atau memicu loop `steam.exe`.

## 6. Yang Diserahkan ke Implementer
- Detail implementasi parser unit-tested di `profile.rs`, refactor kecil di `cli.rs`/`main.rs`/`spawner.rs`, pembaruan path binary pada 3 file E2E test di `crates/executable-runner/tests/`, dan verifikasi penuh (unit test 3 jalur, `clippy -D warnings`, Miri, serta uji live ZZZ & HSR memakai sintaks baru `dolphin-shadow PROFILE=zzz ...` dan `dolphin-shadow PROFILE=hsr ...`).
