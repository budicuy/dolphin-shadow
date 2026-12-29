<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Milestone 5 Wave 5C — Promosi Token/CryptoAPI, Perbaikan Live `StarRail.exe`, & Batas Frontier Saat Ini

> **Catatan Status (2026-12-30):** Dokumen ini adalah arsip historis titik `240b8a2` sebelum penembusan visual Wayland, Chromium IPC Split-Plane, dan Zero-IPC Unified Input Fabric. Untuk status penutupan resmi Milestone 5 yang mutakhir (`HEAD = b90d1a8`), lihat [2026-12-30-milestone5-full-report.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/reports/2026-12-30-milestone5-full-report.md).

- **Tanggal:** 2026-12-29
- **Rentang commit:** `5fc1751..HEAD` (`main`)
- **Spec acuan:** [2026-12-29-milestone5-full-plugins-visual-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone5-full-plugins-visual-playable-design.md)
- **Plan acuan:** [2026-12-29-milestone5-wave5c-visual-wayland-live-hsr.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/plans/2026-12-29-milestone5-wave5c-visual-wayland-live-hsr.md)

## 1. Ringkasan Perubahan (Task 1–4)

| Commit | Komponen | Ringkasan |
|---|---|---|
| `a60a3c5` | `linux-host` | Membuat `token_crypto_wave5c.rs` (handle token bertag `0x544F_...` untuk `OpenProcessToken`/`GetTokenInformation` `TokenUser`+`TokenElevation` dengan `TokenUserLayout` 16B/`SyntheticSidLayout` 12B, terisolasi di `close_handle_inner`, plus legacy CryptoAPI `CryptAcquireContextA/W`/`CryptReleaseContext`/`CryptCreateHash`/`CryptHashData`/`CryptGetHashParam`/`CryptDestroyHash` di atas `CryptoProvider::compute_hash_oneshot`). |
| `8257e45` | `linux-host`, `wayland-runner` | Membersihkan minor Wave 4C: `k32_map_view_of_file_ex`/`k32_heap_compact` ke `u64`, `ACTIVE_RUNTIME_TEST_LOCK` di seluruh pemanggil `make_test_state*()` (sekaligus memperbaiki self-deadlock duplikat lock pada 3 test), upgrade parser modifier `user32_wvsprintf_a` (`-`/`+`/` `/`#`/`0`, width, `.precision`, `h`/`l`/`ll`/`I64`, `%p`), regression test `user32_enum_display_settings_w_stops_enumeration_past_mode_zero`, dan telemetri `[VISUAL] vkCreateWaylandSurfaceKHR` / `vkQueuePresentKHR` (`PRESENT_FRAME_COUNT`). |
| `b4eabff` | `fixtures/windows-m5`, `executable-runner` | Menambah fixture PE64 `wave5c_token_crypto_format_test.exe` (`5.0K`) dan E2E test `wave_five_c_token_crypto_wvsprintf_and_display_enum_pass_e2e` yang memverifikasi token/double-close, SHA-256 NIST vector nyata via `OpenSslCryptoProvider`, modifier `wvsprintfA`, dan batas enumerasi `EnumDisplaySettingsW`. |
| `2bf6538` | `linux-host` | **Fix live #1 (`mhypbase.dll+0x5c826c`):** Propagasi slot Static TLS (`gs:[0x58]`) modul yang baru dimuat via `LoadLibrary` ke seluruh thread aktif (menghilangkan SIGSEGV `si_addr=0xd0`). |
| `18a4ccc` | `linux-host` | **Fix live #2 (`ws2_32` spin loop):** Implementasi nyata `#![no_std]` untuk `inet_pton`, `ioctlsocket`, `select`, `WSAEventSelect`, `WSAEnumNetworkEvents`, `WSAWaitForMultipleEvents`, dan `__WSAFDIsSet` di atas `sys_ioctl`/`sys_poll` (menghentikan busy-spin 100% CPU). |
| `f663f4e` | `linux-host` | **Fix live #3 (`NtQueryInformationThread` + race TLS):** Menangani kelas `0, 9, 12, 16, 17 (ThreadHideFromDebugger), 22, 35, 40`, menutup race window `CreateThread` ↔ `LoadLibrary` pada propagasi Static TLS (`propagate_all_static_tls_to`), serta memperbaiki nilai trace `OpenProcessToken`/`CryptAcquireContext*` menjadi `1`. |
| `240b8a2` | `linux-host` | Menambah petunjuk stack caller (`module+0xRVA`) pada `[EXIT] ExitProcess(...)` saat `--trace-loader` aktif. |

## 2. Hasil Uji Live `StarRail.exe` (Pendekatan 1)

Konfigurasi standar Spec M5: `WIN64_PREFIX=/tmp/hsr_m5c_prefix` (berisi DXVK v3.2.1 `dxgi.dll` `5.1M` & `d3d11.dll` `7.0M` dari Proton-CachyOS lokal), `WIN64_PARENT_PROCESS=steam.exe`, `BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`, `--driver-mode=safe --drive=D=/mnt/SSD_Data/GAME/HSR --trace-loader`.

| Putaran | Exit / Sinyal | Kemajuan Terukur | Temuan Utama |
|---|---|---|---|
| Run 1 (15s) | `RC=139` | `vkCreateWaylandSurfaceKHR (rc=0)`, DXVK DX11.0, `hoyochannel`, `incontrolnative`, `aksoundengine` termuat | `SIGSEGV at mhypbase.dll+0x5c826c (si_addr=0xd0)`: `gs:[0x58][7] == NULL` saat DLL `.tls` dimuat setelah worker thread berjalan. |
| Run 2 (15s) | `RC=1` / `139` | `mhypbase.dll+0x5c826c` hilang; `Direct3D 11.0 [level 11.1]`, `NVIDIA GeForce GTX 1660 SUPER`, `InControl 1.8.8`, `WwiseUnity: Sound engine initialized successfully` | Busy-spin `ws2_32.dll` (`select`, `WSAWaitForMultipleEvents`, `WSAEnumNetworkEvents`, `WSAEventSelect`, `ioctlsocket`, `inet_pton`); saat trace, `aksoundengine.dll+0x1a539d` memicu `int 0x29` (`__fastfail(7)` / `abort()`) ketika detach. |
| Run 3 (20s) | `RC=1` / `139` | 6 stub `ws2_32` hilang sepenuhnya; `OpenProcessToken` (17×) dan `CryptAcquireContextW` (2×) terverifikasi aktif di jalur startup | Terdeteksi `ExitProcess(0x901)` (`2305`) sesudah `NtQueryInformationThread` mengembalikan `0xC000_0003`. |
| Run 4–5 (20s) | `RC=1` | Race `CreateThread ↔ LoadLibrary` TLS ditutup; `D:\UnityCrashHandler64.exe` keluar `0x0` bersih; nol `SIGSEGV` | Terdeteksi `[NTQIT] unsupported class=17 len=4` (`ThreadHideFromDebugger`). |
| Run 6 (30s) | `RC=1` | Nol `SIGSEGV`, nol `[NTQIT]` unsupported, nol stub `ws2_32` | Tetap memanggil `[EXIT] ExitProcess(0x901)` (diikuti stack hint `gameassembly.dll+0x43716a8` / kemungkinan kode ter-JIT `mhypbase.dll`) **sebelum** menerbitkan `[SCM]`/`[DEVIO]` atau frame `[VISUAL] vkQueuePresentKHR #1`. |

### Evaluasi Jujur Kriteria Visual & Keputusan 1A
- **Tercapai:** Lantai simbol `0 missing` OS di 41/41 biner HSR, inisialisasi **DXVK DX11.0 (`level 11.1`)** pada GPU nyata (`NVIDIA GeForce GTX 1660 SUPER`), pembuatan **surface Vulkan Wayland nyata (`vkCreateWaylandSurfaceKHR rc=0`)**, inisialisasi **InControl 1.8.8** dan **WwiseUnity 2019.2.14**, serta eliminasi crash TLS `mhypbase.dll` dan busy-spin `ws2_32`.
- **Belum tercapai (frontier baru):** `[VISUAL] vkQueuePresentKHR frame=#1` belum terpicu dan screenshot `spectacle` tidak diambil karena proses keluar lewat `ExitProcess(0x901)` (`2305`) lebih dulu sebelum merender frame atau memanggil `[SCM]`/`[DEVIO]`.
- **Evaluasi Keputusan 1A:** Belum ditemukan bukti bahwa `HoYoKProtect.sys` membutuhkan pergantian `TEB↔KPCR` / `SIGILL` / sintesis `KTHREAD`/`MDL` karena `OpenSCManagerW` / `CreateFileW("\\.\HoYoKProtect")` belum pernah dicapai sebelum `ExitProcess(0x901)`. Langkah berikut yang paling bernilai adalah melacak penyebab eksak `ExitProcess(0x901)` (serta `RegisterWaitForSingleObject` / `GetConsoleScreenBufferInfo` / `api-ms-win-appmodel-runtime-l1-1-2` / `shcore.dll` dan pemeriksaan caller exact `[rsp]` sebelum `win64_exit_process` mengonsumsi frame).
- **Kebersihan lingkungan:** 0 proses zombie; `/tmp/hsr_m5c_prefix` dan `/tmp/hsr_m5c_*.log` sudah dihapus.

## 3. Gerbang Verifikasi Penuh

| Gerbang | Hasil |
|---|---|
| `cargo build --release --workspace` | PASS (`win64-runner` **1.4M**, `win64-wayland-runner` **2.8M**) |
| `readelf -d target/release/win64-runner` | Zero dynamic section (**100% statis**, bebas `libc`/`libstd`) |
| `cargo test --workspace --quiet` | **298/298 PASS** (`executable-runner` 35, `linux-host` 116, `portable-executable` 22, `wayland-runner` 51, `windows-runtime` 74). Catatan: 1 kejadian flake FD-reuse teramati pada `win64_api_runtime_drop_closes_remaining_ntsync_events` saat berjalan paralel dengan test socket baru; lulus bersih saat diulang. |
| `cargo clippy --workspace --all-targets -- -D warnings` | **0 warnings** |
| Diff `portable-executable` / `windows-runtime` (`5fc1751..HEAD`) | **0 perubahan** (baseline Miri 96/96 PASS tetap berlaku) |
| Audit statis `AGENTS.md` | `#[allow]`/`#![allow]`: **0**, `.unwrap()`/`.expect()` di 4 crate inti: **0**, kebocoran `dolphin`/`shadow`: **0** (6 baris adalah negative assertion test), header copyright hilang: **0**, zombie: **0**. |
