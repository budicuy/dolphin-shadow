<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Milestone 4 Wave 4C — `CryptoProvider` OpenSSL (`bcrypt`), IOCP NTSync-Only, Threadpool/TimerQueue, 4 SDK Login + 9 Plugin Gameplay (`0 Missing` OS), & Verifikasi Live `StarRail.exe`

**Tanggal:** 2026-12-29  
**Rentang commit:** `130b7f4..HEAD` (branch `main`, dasar pasca Wave 4B `130b7f4`)  
**Status Wave 4C & Milestone 4:**
- Seluruh **977 simbol bernama + 90 ordinal** (`SymbolRegistry::wave_four_c()`) selesai, bebas duplikat, dan lulus gerbang **`0 missing` OS** pada seluruh **4 SDK login + 9 plugin gameplay target HSR**.
- Fixture PE64 Wave 4C (`SHA-256`, `HMAC-SHA256`, `AES-128-CBC`, IOCP NTSync FIFO, `InitOnceExecuteOnce`, `TimerQueue`, `WinHttpCrackUrl`, `UuidCreate`, `GetProcessMemoryInfo`) **PASS E2E**.
- Uji live **`StarRail.exe`** (dengan DXVK v3.2.1 + `--driver-mode=safe` + `--trace-loader`) menembus **Boehm GC**, **`EventRegister`/`EventSetInformation`**, **`HoYoChannel`/`GfxPluginHoYoChannel`**, memuat `D:/StarRail_Data/data.unity3d`, menginisialisasi **Unity 2019.4.34f1**, **Direct3D 11.0 [level 11.1] (`NVIDIA GeForce GTX 1660 SUPER`, `VRAM: 6144 MB`)**, dan **`<RI> Input initialized.`**, bertahan hidup **penuh 60 detik (`RC=124`, 0 crash, 0 `[UNHANDLED]`, 0 `[MSGBOX]`)**.
- **Evaluasi Jujur Batas M4 → M5:** Proses `StarRail.exe` bertahan 60s tanpa crash di fase pasca-inisialisasi input sambil mengulang `[STUB] advapi32.dll!OpenProcessToken`, sehingga panggilan `[SCM]`/`[DEVIO]` dari `mhypbase.dll`, layar login native (`AccountPlatNative`/`HYPass`), maupun WebView Chromium (`ZFGameBrowser.exe`/`zf_cef.dll`) **belum tercapai** dalam jendela 60s. Oleh karena itu **keputusan 1A belum terpicu** (tidak ada bukti `.sys` membutuhkan `TEB↔KPCR` / `SIGILL` / struktur kernel internal), dan target playable interaktif penuh / login diteruskan ke langkah berikutnya (Milestone 5).

## 1. Ringkasan Perubahan

| Task | Commit | Ringkasan |
|---|---|---|
| Task 1 | `7e38935` | `windows-runtime` (`#![no_std]`, Miri-verified): `iocp_types.rs` (`IocpId`, `CompletionPacket`, `CompletionQueue` FIFO inline 16), `crypto_types.rs` (`CryptoAlgorithm`, `CipherChainingMode`, tagged `BCrypt*Handle`, `BCryptAuthCipherModeInfoLayout` 88B fixed-width + asserts), `wave4c_symbols.rs` (87 nama + 12 ordinal `wldap32.dll`), `HandleEntry::IoCompletionPort`, dan `SymbolRegistry::wave_four_c()` (**977 nama + 90 ordinal**). |
| Task 2 | `77ac0e1` | `linux-host`: `iocp_threadpool_api.rs` (`IocpTable` 100% NTSync-only dengan unlock `FutexLock` sebelum `wait_single_raw`, `CreateTimerQueue*`/`QueueUserWorkItem`/`CreateWaitableTimerW`/`InitOnceExecuteOnce`/`SignalObjectAndWait`, dan seluruh 45 simbol `kernel32.dll` Wave 4C). |
| Task 3 | `5a03da3` | `linux-host`: `crypto_provider.rs` (trait `#![no_std]` `CryptoProvider` + 11 API `bcrypt.dll`), `thin_modules_wave4c.rs` (5 modul builtin baru `avrt.dll` `0x1E`, `psapi.dll` `0x1F` pembaca `/proc/self/statm` 72B dengan `working_set_size` offset 16, `rpcrt4.dll` `0x20` UUID v4, `propsys.dll` `0x21`, `mfplat.dll` `0x22`), perluasan `advapi32.dll` (+3 Reg, +3 ETW `EventRegister`/`EventUnregister`/`EventWrite`, +7 legacy CryptoAPI traced stubs per 2A), `wldap32.dll` (+12 ordinal), dan `opengl32.dll` (+3). |
| Task 4 | `dbe2147` | `wayland-runner` & `executable-runner`: `OpenSslCryptoProvider` (`dlopen("libcrypto.so.3"/".4")`, EVP SHA-256/384/512/SHA-1/MD5, HMAC, AES-128/192/256 CBC & GCM), `WinHttpCrackUrl` (`UrlComponentsWLayout` 104B dengan `n_port` offset 36, dual-mode zero-copy & copy), `user32.dll!{EnumThreadWindows, SendMessageCallbackW, wvsprintfA}`, serta `SymbolRegistry::wave_four_c()` pada perintah `inspect` kedua runner (termasuk perbaikan indentasi `executable-runner/src/main.rs`). |
| Task 5 | `750a3de` | Fixture PE64 `fixtures/windows-m4/wave4c_sdk_gameplay_test.exe` (`bcrypt_m4.def`, `winhttp_m4.def`, `rpcrt4_m4.def`, `psapi_m4.def`, perluasan `kernel32_m4.def`), E2E `wave_four_c_crypto_iocp_timer_winhttp_and_thin_dlls_pass_e2e`, dan gerbang `wave_four_c_inspect_four_login_sdks_and_nine_gameplay_plugins_has_zero_os_missing`. |
| Task 6 | *(commit ini)* | 2 iterasi TDD dari uji live `StarRail.exe`: (1) `crates/linux-host/src/thread_suspend.rs` (`SIGUSR2` + `futex` + `sys_tgkill` untuk `SuspendThread`/`ResumeThread`/`GetThreadContext` nyata yang melewati Boehm GC); (2) `advapi32.dll!EventSetInformation` (menutup `SIGSEGV at unknown+0x0` pasca `EventRegister`). Uji live 15s → 60s, verifikasi penuh, dan laporan ini. |

## 2. Hasil Verifikasi Kualitas

| Gerbang | Hasil |
|---|---|
| `cargo build --release --workspace` | PASS (`win64-runner` statis **1.1M**, `win64-wayland-runner` **2.3M**) |
| `readelf -d target/release/win64-runner` | `Disana tidak ada daerah dinamis dalam berkas ini.` (100% statis) |
| `cargo test --workspace` | **268/268 PASS** (`executable-runner` 30, `linux-host` 103, `portable-executable` 22, `wayland-runner` 42, `windows-runtime` 71; 0 gagal) |
| `cargo +nightly miri test -p portable-executable -p windows-runtime` | **93/93 PASS** (`portable-executable` 22/22 dalam 5.03s, `windows-runtime` 71/71 dalam 585.60s; 0 UB) |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warning) |
| Audit `#[allow(...)]` / `#![allow(...)]` di `crates/` | **0** |
| Audit `.unwrap()` / `.expect()` di 4 crate inti | **0** |
| Audit `libcrypto`/`libssl`/`dlopen`/`wayland`/`vulkan`/`pipewire` di 4 crate inti | **0 kode** (hanya 2 baris komentar doc pra-eksis di `crypto_wintrust_api.rs`) |
| Audit kebocoran `dolphin`/`shadow` (`crates/` + `fixtures/windows-m4/`) | **0** (hanya 6 assertion negatif `!lowered.contains(...)`) |
| Gerbang `0 missing` OS pada 13 DLL target HSR | PASS (0 simbol OS hilang; hanya `dxgi.dll!CreateDXGIFactory` & `d3d11.dll!D3D11CreateDevice` eksternal DXVK) |
| Proses zombie runner/game & sisa `/tmp/hsr_m4*` | **0** zombie runner/game (`xdg-open` defunct adalah proses desktop lain); `/tmp/hsr_m4*` bersih |

*Catatan kejujuran pengujian:* `win64_api_runtime_drop_closes_remaining_ntsync_events` sempat flake 1 kali pada Task 5 akibat reuse FD paralel oleh test lain yang tidak memegang `ACTIVE_RUNTIME_TEST_LOCK`, lalu lulus bersih pada re-run dan pada run penuh 268/268 di Task 6.

## 3. Kronologi Uji Live `StarRail.exe` (`--driver-mode=safe` + DXVK v3.2.1 + `--trace-loader`)

1. **Run awal (15s, pasca Task 5):** `RC=255` — **Tembus** `EventRegister` (crash `SIGSEGV at unknown+0x0` hilang), namun berhenti di:
   - `[STUB] kernel32.dll!SuspendThread (first call, returning 0x0)`
   - `[STUB] kernel32.dll!GetThreadContext (first call, returning 0x0)`
   - `[MSGBOX] "Fatal error in GC": "SuspendThread loop failed"`
2. **Iterasi 1 (15s, setelah `SIGUSR2` + `futex` `SuspendThread`/`ResumeThread`/`GetThreadContext` nyata):** `RC=139` — **Tembus** Boehm GC (`Fatal error in GC` hilang total), lalu mencapai `[PROC-MISS] GetProcAddress(advapi32.dll, "EventSetInformation")` diikuti `[CRASH] SIGSEGV at unknown+0x0` dengan argumen register `rcx=0x1` (handle sintetis `EventRegister`), `rdx=0x2` (`EventProviderSetTraits`), `r8=0x700f7a03610`, `r9=0x26`.
3. **Iterasi 2 (15s & 60s, setelah menambahkan `advapi32.dll!EventSetInformation`):** **`RC=124` (bertahan hidup penuh 15s dan 60s tanpa crash!)**:
   - `Loading player data from D:/StarRail_Data/data.unity3d`
   - `HoYoChannel.dll` & `GfxPluginHoYoChannel.dll` terinisialisasi (mencoba `SearchPathW` SDK opsional `steam_api64.dll`/`play_pc_sdk.dll`/dll dan mencatat error 2 secara normal)
   - `Initialize engine version: 2019.4.34f1 (d3220df6cd)`
   - `Direct3D: Version: Direct3D 11.0 [level 11.1] Renderer: NVIDIA GeForce GTX 1660 SUPER (ID=0x73df) VRAM: 6144 MB`
   - `<RI> Input initialized.`
   - Ekor log 60s menampilkan **11 pengulangan** `[STUB] advapi32.dll!OpenProcessToken (call, returning 0x0)` dan tidak ada `[CRASH]`, `[UNHANDLED]`, maupun `[MSGBOX]`.

## 4. Evaluasi Keputusan 1A & Rekomendasi Langkah Berikutnya (Milestone 5)

- **Keputusan 1A (`HoYoKProtect.sys` / `DriverMode::Host`):** **BELUM TERPICU** (0 panggilan `[SCM]` dan 0 panggilan `[DEVIO]` dalam jendela 60s).
- **Kandidat tindak lanjut cepat menuju layar login & gameplay (M5):**
  1. Promosikan `advapi32.dll!OpenProcessToken` + `GetTokenInformation` (token user/elevation minimal) dan `advapi32.dll!CryptAcquireContextW` (berdasarkan `[STUB]` berulang di log 60s), serta selidiki apakah jendela Wayland DX11 sudah menampilkan frame atau tertahan pada salah satu probe `user32.dll!EnumDisplayDevicesA` / `kernel32.dll!GetLocaleInfoW`.
  2. Tambahkan `advapi32.dll!EventSetInformation` ke `SymbolRegistry::wave_four_c()` bila diperlukan untuk audit statis konsisten (saat ini sudah teresolusi dinamis di `os_builtins_wave3a.rs`).
  3. Lanjutkan verifikasi `mhypbase.dll` (`[SCM]`/`[DEVIO]`), login native (`AccountPlatNative`/`HYPass`), serta (bila server mewajibkan captcha/webview) runtime Chromium `zf_cef.dll`/`ZFGameBrowser.exe` di Milestone 5.
