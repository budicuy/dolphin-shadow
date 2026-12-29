<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Verifikasi Milestone 5 Wave 5B — Kelompok Chromium/CEF (484 Simbol OS) & Gerbang `0 Missing` OS pada 41 Biner HSR

- **Tanggal:** 2026-12-29
- **Rentang Commit:** `309a524..f05628a` (`main`)
- **Spec Acuan:** [2026-12-29-milestone5-full-plugins-visual-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone5-full-plugins-visual-playable-design.md)
- **Plan Acuan:** [2026-12-29-milestone5-wave5b-cef-plugins-ordinals.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/plans/2026-12-29-milestone5-wave5b-cef-plugins-ordinals.md)

## Ringkasan Pencapaian

| Task | Commit | Perubahan Utama |
|---|---|---|
| Task 1 | `6ed5598` | `windows-runtime`: `wave5b_symbols.rs` (464 bernama + 20 ordinal dari manifes otoritatif), `SymbolRegistry::wave_five_b()` (**1.713 bernama + 110 ordinal**), uji keunikan `O(n log n)` ramah Miri. |
| Task 2 | `94c8389` | `linux-host`: perbaikan `ensure_dll_extension` (mempertahankan `.drv`/`.exe`/`.sys`/`.ocx`/`.cpl`), `cef_thin_modules_wave5b.rs` (20 modul tipis baru `0x2B..0x3E`, 82 bernama + 2 ordinal: `uxtheme!#47`, `winspool.drv!#203`). |
| Task 3 | `e9e8f09` | `linux-host`: `cef_os_wave5b.rs` (perluasan 14 modul OS non-grafis: 170 bernama + 5 ordinal termasuk `RaiseFailFastException` `noreturn`, validasi `u64::MAX` pada `VirtualAllocEx`/`VirtualFreeEx`/`WriteProcessMemory`, `WSASetEvent`, `PathFindExtensionW`/`PathRemoveExtensionW`, `SHGetSpecialFolderPathW`, dan `shell32!#680`). |
| Task 4 | `a61c080` | `wayland-runner` & `executable-runner`: `user32_wave5b.rs` (+118 simbol, `Rect`/`SetPropW`/`GetPropW`/`RegisterWindowMessageW`/`EnumDisplaySettingsExW`), `gdi32_wave5b.rs` (+94 simbol), `ole_com_api.rs` (+13 ordinal `oleaut32.dll` → 22 ordinal total), dan pengalihan `inspect` kedua runner ke `SymbolRegistry::wave_five_b()`. |
| Task 5 | `f05628a` | Fixture PE64 `wave5b_cef_ordinals_test.exe` + E2E `wave_five_b_cef_modules_and_ordinals_pass_e2e` + gerbang `wave_five_b_inspect_all_39_plugins_starrail_and_zfgamebrowser_has_zero_os_missing` (**41/41 biner HSR `0 missing` OS**). |

## Bukti Gerbang Verifikasi

- **Release Build (`cargo build --release --workspace`):** PASS (`5.04s`)
  - `target/release/win64-runner`: **1.4M**, `readelf -d`: **tidak ada bagian dinamis (100% statis)**.
  - `target/release/win64-wayland-runner`: **2.8M**.
- **Unit & E2E Tests (`cargo test --workspace`):** **288/288 PASS**
  - `executable-runner` (end-to-end): **34/34 PASS** (termasuk `wave_five_b_cef_modules_and_ordinals_pass_e2e` dan `wave_five_b_inspect_all_39_plugins_starrail_and_zfgamebrowser_has_zero_os_missing`).
  - `linux-host`: **110/110 PASS**.
  - `portable-executable`: **22/22 PASS**.
  - `wayland-runner`: **48/48 PASS**.
  - `windows-runtime`: **74/74 PASS**.
- **Clippy (`cargo clippy --workspace --all-targets -- -D warnings`):** **0 warning**.
- **Miri (`cargo +nightly miri test -p portable-executable -p windows-runtime`):** **96/96 PASS** (`portable-executable` 22/22 dalam `5.05s`, `windows-runtime` 74/74 dalam `831.63s`, **0 UB**).
- **Audit Statis `AGENTS.md`:**
  - `#[allow(...)]` / `#![allow(...)]`: **0**
  - `.unwrap()` / `.expect()` di 4 crate inti: **0**
  - Kebocoran `dolphin`/`shadow` di luar header baris 1 & assert negatif test: **0**
  - Header copyright baris 1 hilang pada `.rs` yang diubah: **0**

## Catatan Simbol Eksternal Disk yang Sah (Bukan OS Missing)

Pada seluruh 41 biner HSR (39 plugin DLL + `StarRail.exe` + `ZFGameBrowser.exe`), satu-satunya entri `[MISSING]` adalah impor antar-DLL game/DXVK yang berada di disk: `zf_cef.dll!*` (55), `chrome_elf.dll!*` (13), `dxgi.dll!CreateDXGIFactory` & `dxgi.dll!CreateDXGIFactory1` (2), `d3d11.dll!D3D11CreateDevice` (1), dan `UnityPlayer.dll!UnityMain` (1) — **total 72 simbol eksternal disk, 0 simbol OS hilang**.

## Langkah Selanjutnya

- **Wave 5C (Pendekatan 1):** Lantai simbol seluruh 39 plugin DLL HSR + `StarRail.exe` + `ZFGameBrowser.exe` kini **100% tertutup (`0 missing` OS)**. Fokus berikutnya adalah menyusun rencana dan mengeksekusi **Wave 5C**: promosi `OpenProcessToken`/`GetTokenInformation`/`CryptAcquireContextW`, perapian minor deferred Wave 4C/5A/5B, dan uji live bertahap `StarRail.exe` hingga frame DX11 tampil nyata di Wayland, `mhypbase.dll` lolos, dan mencapai layar judul/login/playable.
