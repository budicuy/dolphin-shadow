<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Verifikasi Milestone 5 Wave 5A — 35 Plugin Non-CEF HSR (`0 Missing` OS), Forwarding `api-ms-win-crt-*`, & `BuiltinPriority::FallbackAfterDisk`

- **Tanggal:** 2026-12-29
- **Rentang Commit:** `b67339a..4ac4d88` (`main`)
- **Spec Acuan:** [2026-12-29-milestone5-full-plugins-visual-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone5-full-plugins-visual-playable-design.md)
- **Plan Acuan:** [2026-12-29-milestone5-wave5a-non-cef-plugins-ucrt-fallback.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/plans/2026-12-29-milestone5-wave5a-non-cef-plugins-ucrt-fallback.md)

## Ringkasan Pencapaian

| Task | Commit | Perubahan Utama |
|---|---|---|
| Task 1 | `502df6a` | `windows-runtime`: `BuiltinPriority::FallbackAfterDisk`, `register_with_priority`, forwarding `api-ms-win-crt-*` → `msvcrt.dll`, `wave5a_symbols.rs` (272 simbol baru dari manifes otoritatif), dan `SymbolRegistry::wave_five_a()` (**1.249 bernama + 90 ordinal**). |
| Task 2 | `a3c5068` | `linux-host`: dukungan `FallbackAfterDisk` pada ketiga titik pencarian `ModuleLoader` (`get_module_handle_by_name`, `load_library_inner`, `map_and_init_pe`), `crt_wave5a.rs` (36 simbol UCRT `msvcrt.dll`, 15 `vcruntime140.dll`, 118 `msvcp140.dll`, 6 `concrt140.dll`) dengan prioritas `FallbackAfterDisk` (`0x27..0x29`). |
| Task 3 | `1f05892` | `linux-host`: `os_wave5a.rs` (5 modul baru: `dinput8.dll` `0x23`, `secur32.dll` `0x24`, `userenv.dll` `0x25`, `wininet.dll` `0x26`, `cfgmgr32.dll` `0x2A`, plus perluasan `kernel32` +21, `advapi32` +2, `bcrypt` +3, `crypt32` +13, `dbghelp` +7, `shlwapi` +2, `ws2_32` +3) dan `SrwLockLayout::try_acquire_shared`. |
| Task 4 | `367077c` | `wayland-runner` & `executable-runner`: perluasan `user32.dll` (+11), `gdi32.dll` (+3), `ole32.dll` (+2), dan pengalihan `inspect` kedua runner ke `SymbolRegistry::wave_five_a()`. |
| Task 5 | `4ac4d88` | Fixture PE64 `fixtures/windows-m5/` (`wave5a_plugins_ucrt_test.exe` + `vcruntime140_override_probe.dll`), E2E `wave_five_a_dinput8_ucrt_and_fallback_after_disk_pass_e2e` (membuktikan jalur `VCR_SOURCE=BUILTIN` dan `VCR_SOURCE=DISK`), serta gerbang `wave_five_a_inspect_all_35_non_cef_plugins_and_starrail_has_zero_os_missing`. |

## Bukti Gerbang Verifikasi

- **Release Build (`cargo build --release --workspace`):** PASS (`4.69s`)
  - `target/release/win64-runner`: **1.2M**, `readelf -d`: **tidak ada bagian dinamis (100% statis)**.
  - `target/release/win64-wayland-runner`: **2.5M**.
- **Unit & E2E Tests (`cargo test --workspace`):** **278/278 PASS**
  - `executable-runner` (end-to-end): **32/32 PASS** (termasuk `wave_five_a_dinput8_ucrt_and_fallback_after_disk_pass_e2e` dan `wave_five_a_inspect_all_35_non_cef_plugins_and_starrail_has_zero_os_missing`).
  - `linux-host`: **106/106 PASS**.
  - `portable-executable`: **22/22 PASS**.
  - `wayland-runner`: **45/45 PASS**.
  - `windows-runtime`: **73/73 PASS**.
- **Clippy (`cargo clippy --workspace --all-targets -- -D warnings`):** **0 warning**.
- **Miri (`cargo +nightly miri test -p portable-executable -p windows-runtime`):** **95/95 PASS** (`portable-executable` 22/22 dalam `5.05s`, `windows-runtime` 73/73 dalam `811.19s`, **0 UB**).
- **Audit Statis `AGENTS.md`:**
  - `#[allow(...)]` / `#![allow(...)]`: **0**
  - `.unwrap()` / `.expect()` di 4 crate inti: **0**
  - Kebocoran `dolphin`/`shadow` di luar header copyright & assert negatif test: **0**
  - Header copyright baris 1 hilang pada `.rs` yang diubah: **0**
  - Dependensi terlarang (`libc`/`libcrypto`/`libssl`/`wayland`/`vulkan`/`pipewire`/`std::`) di 4 crate inti: **0** (hanya muncul dalam teks komentar penjelasan "tanpa `libc`").

## Langkah Selanjutnya

- **Wave 5B:** Menutup 484 simbol Win32 OS kelompok Chromium/CEF (464 bernama + 20 ordinal) agar **seluruh 39 plugin DLL HSR + `StarRail.exe` + `ZFGameBrowser.exe`** mencapai `0 missing` OS.
- **Wave 5C (Pendekatan 1):** Memperbaiki `EnumDisplaySettingsW`, mempromosikan `OpenProcessToken`/`GetTokenInformation`/`CryptAcquireContextW`, membersihkan minor deferred Wave 4C, lalu menjalankan iterasi visual live `StarRail.exe` menuju frame DX11 Wayland, `mhypbase.dll`, layar judul/login, dan gameplay.
