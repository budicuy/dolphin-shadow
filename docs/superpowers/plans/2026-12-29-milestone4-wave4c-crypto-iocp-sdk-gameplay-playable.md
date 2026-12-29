<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Milestone 4 Wave 4C — `CryptoProvider` OpenSSL (`bcrypt`), IOCP NTSync-Only, Threadpool/TimerQueue, 4 SDK Login + 9 Plugin Gameplay (`0 Missing` OS), & Verifikasi Live `StarRail.exe` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup seluruh **96 simbol OS unik** (84 bernama + 12 ordinal `wldap32.dll`) pada 4 SDK login/jaringan (`AccountPlatNative`, `HYPass`, `HoYoNetworkSDK`, `HoYoSDKNetworkFallback`) dan 9 plugin gameplay (`cri_ware_unity`, `cri_mana_vpx`, `kcp`, `xlua`, `xluau`, `GfxPluginHoYoChannel`, `HoYoChannel`, `Astrolabe`, `d3dcompiler_47`) ditambah 3 simbol ETW `advapi32.dll` (`EventRegister`/`EventUnregister`/`EventWrite`) dari temuan live Wave 4B, membangun `CryptoProvider` OpenSSL (`bcrypt.dll`), IOCP 100% NTSync-only, Threadpool/TimerQueue, `WinHttpCrackUrl`, dan 5 modul tipis (`avrt`, `psapi`, `rpcrt4`, `propsys`, `mfplat`), lalu menguji live `StarRail.exe` menuju DX11 Wayland, `mhypbase.dll`, dan verifikasi gerbang M4.

**Architecture:** Tipe domain IOCP (`CompletionQueue`, `IocpId`, `HandleEntry::IoCompletionPort`), konstanta/layout kriptografi (`CryptoAlgorithm`, `CipherChainingMode`, `BCryptAuthCipherModeInfoLayout`), dan `SymbolRegistry::wave_four_c()` (977 nama + 90 ordinal) ditempatkan murni `#![no_std]` dan Miri-verified di `windows-runtime`. Trait `CryptoProvider`, handler `bcrypt.dll`, IOCP NTSync-only, Threadpool/TimerQueue, sisa `kernel32`/`advapi32`/`wldap32`/`opengl32`, dan 5 modul tipis ditempatkan di `linux-host` (`#![no_std]`, nol `libc`/OpenSSL). Implementasi OpenSSL nyata (`dlopen("libcrypto.so.3"/".4")`), `WinHttpCrackUrl`, dan 3 fungsi `user32.dll` ditempatkan di `wayland-runner`.

**Tech Stack:** Rust 2024 (`#![no_std]` 4 crate inti + `std`/`dlopen` khusus `wayland-runner`), OpenSSL `libcrypto.so.3`/`.4`, DXVK v3.2.1 (`/home/budicuy/Faugus/stella-sora/drive_c/windows/system32/{dxgi.dll,d3d11.dll}`), clang/lld-link freestanding PE64 fixtures, Miri nightly, Clippy `-D warnings`.

**Spec:** [2026-12-29-milestone4-starrail-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone4-starrail-playable-design.md)  
**Wave 4B Report:** [2026-12-29-milestone4-wave4b-report.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/reports/2026-12-29-milestone4-wave4b-report.md)

## Global Constraints

- **Isolasi repo:** Dilarang memodifikasi atau menyalin kode dari `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`. Jangan pernah meng-commit biner berhak cipta (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`, `dxgi.dll`, `d3d11.dll`, atau DLL plugin/SDK HSR).
- **Penamaan & copyright:** Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, biner, `Cargo.toml`, komentar, atau output CLI (kecuali nama folder root dan baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` pada setiap berkas `.rs`).
- **Kualitas & keamanan Rust:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`/`.expect()` di 4 crate inti, `dead_code = "deny"`, komentar bergaya Linux kernel-doc pada API publik dan `// SAFETY:` di atas setiap blok `unsafe`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]` (`IocpId`, `BCryptAlgHandle`, `BCryptHashHandle`, `BCryptKeyHandle`), struct ABI `#[repr(C)]` fixed-width + compile-time `size_of`/`offset_of!` asserts (`BCryptAuthCipherModeInfoLayout`, `ProcessMemoryCountersLayout`, `UrlComponentsWLayout`), enum pengganti multi-`bool` (`CryptoAlgorithm`, `CipherChainingMode`), `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance, inline-first `[T; N]` / `SmallVec`.
- **Kemurnian 4 crate inti:** `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner` wajib tetap `#![no_std]`, bebas `std`/`libc`/OpenSSL/grafis, Miri-verified (`portable-executable` + `windows-runtime`), **NTSync-only** (IOCP wajib memakai event `/dev/ntsync`, tanpa `epoll`/`eventfd`), dan **Wayland-only**.
- **Keputusan 2A & batas M4 → M5:** Implementasi OpenSSL nyata mencakup hashing (`SHA256`/`SHA384`/`SHA512`/`SHA1`/`MD5`/`HMAC`) dan enkripsi simetris (`AES-CBC`/`AES-GCM`), sementara 7 API kunci asimetris/BLOB legacy `advapi32.dll` (`CryptEnumProvidersW`, `CryptExportKey`, `CryptGetProvParam`, `CryptGetUserKey`, `CryptImportKey`, `CryptSetHashParam`, `CryptSignHashW`) dimulai sebagai *traced stub* dan hanya dipromosikan bila terpanggil di jalur login live. Gerbang `0 missing` OS fokus ketat pada 4 SDK login + 9 plugin gameplay terdaftar (`telemetry.dll`, `MiHoYoSDKUploader.dll`, `abci.dll`, dan Chromium `zf_cef.dll` di luar cakupan M4).

## Review Focus

1. **Kebenaran kriptografi OpenSSL `BCrypt` & validasi buffer/handle:** `BCryptHashData`/`BCryptFinishHash` wajib cocok dengan vektor NIST SHA-256 (`"abc"` → `ba7816bf...`) dan RFC 4231 HMAC-SHA256; `BCryptEncrypt` wajib mendukung AES-128/192/256 CBC (`BCRYPT_BLOCK_PADDING`) dan GCM (menulis auth tag ke `pbTag` pada `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`), menolak handle tidak valid/tertutup (`STATUS_INVALID_HANDLE`), buffer output kurang (`STATUS_BUFFER_TOO_SMALL` + `*pcbResult`), serta input CBC non-kelipatan-16 tanpa padding (`STATUS_INVALID_BUFFER_SIZE`) — diuji di Task 1, Task 3, Task 4, Task 5.
2. **IOCP 100% NTSync-only & semantik multi-paket FIFO:** Posting 2 paket ke `CreateIoCompletionPort` lalu mengambil 1 paket wajib menjaga event manual-reset `/dev/ntsync` tetap signaled agar panggilan ke-2 langsung kembali tanpa blok; mengambil paket terakhir wajib mereset event agar panggilan ke-3 timeout (`WAIT_TIMEOUT`), dan `CloseHandle`/`Drop` wajib menutup objek `/dev/ntsync` tanpa bocor FD — diuji di Task 1, Task 2, Task 5.
3. **ABI `WinHttpCrackUrl` (`URL_COMPONENTSW` 104B) & dual-mode pointer/copy:** Wajib mendukung mode zero-copy (`lpszHostName == NULL && dwHostNameLength > 0` mengembalikan pointer ke dalam string input + panjang karakter) maupun mode salin (`lpszHostName != NULL && dwHostNameLength > 0` menulis UTF-16 null-terminated atau `ERROR_INSUFFICIENT_BUFFER`), memvalidasi `dwStructSize == 104`, dan menolak URL non-HTTP(S)/rusak dengan `ERROR_WINHTTP_INVALID_URL (12005)` — diuji di Task 4 & Task 5.
4. **Gerbang `0 missing` OS pada 13 DLL target & keunikan `SymbolRegistry::wave_four_c()`:** Seluruh **977 simbol bernama + 90 ordinal** pada `SymbolRegistry::wave_four_c()` wajib bebas duplikat, setiap simbol OS wajib meresolusi ke alamat handler non-nol, dan `win64-runner inspect` pada seluruh 4 SDK login + 9 plugin gameplay wajib melaporkan `0` missing OS (hanya `dxgi.dll!CreateDXGIFactory` dan `d3d11.dll!D3D11CreateDevice` sebagai impor eksternal DXVK) — diuji di Task 1, Task 3, Task 5.
5. **Kemurnian 4 crate inti & laporan jujur batas live HSR / M5:** `libcrypto.so`/OpenSSL hanya ada di `crates/wayland-runner` (`win64-runner` tetap 100% statis tanpa daerah dinamis), nol sisa `/tmp/hsr_m4*` dan nol proses zombie pasca uji live, dan laporan Wave 4C mencatat status aktual live HSR (termasuk batas 1A/CEF M5 bila tercapai) secara faktual — diverifikasi di Task 6.

---

### Task 1: `windows-runtime` — `iocp_types.rs`, `crypto_types.rs`, `HandleEntry::IoCompletionPort`, & `SymbolRegistry::wave_four_c()` (`#![no_std]`, Miri-Verified)

**Files:**
- Create: `crates/windows-runtime/src/iocp_types.rs`
- Create: `crates/windows-runtime/src/crypto_types.rs`
- Create: `crates/windows-runtime/src/wave4c_symbols.rs` (87 simbol bernama + 12 ordinal `wldap32.dll`)
- Modify: `crates/windows-runtime/src/handle_table.rs` (tambah `HandleEntry::IoCompletionPort(IocpId)`)
- Modify: `crates/windows-runtime/src/symbol_registry.rs` (tambah `SymbolId::WaveFourC(u16)`, `WAVE_FOUR_C_SYMBOLS`, `WAVE_FOUR_C_ALL_ORDINALS`, `SymbolRegistry::wave_four_c()`)
- Modify: `crates/windows-runtime/src/lib.rs` (re-export seluruh tipe & konstanta Wave 4C)

**Interfaces:**
- Consumes: `SmallVec`, `SymbolEntry`, `OrdinalSymbolEntry`, `SymbolRegistry::wave_four_a()`
- Produces:
  - `windows_runtime::iocp_types::{IocpId, CompletionPacket, CompletionQueue}` (`IocpId(u32)`, `CompletionQueue::push`, `pop`, `is_empty`, `len`, inline-first `SmallVec<[CompletionPacket; 16]>`).
  - `windows_runtime::crypto_types::{CryptoAlgorithm, CipherChainingMode, BCryptAlgHandle, BCryptHashHandle, BCryptKeyHandle, BCryptAuthCipherModeInfoLayout, BCRYPT_ALG_HANDLE_HMAC_FLAG, BCRYPT_BLOCK_PADDING, parse_bcrypt_algorithm, parse_bcrypt_chaining_mode}` (`BCryptAuthCipherModeInfoLayout` `#[repr(C)]`, 88B fixed-width + compile-time `size_of`/`offset_of!` asserts; tag bit atas handle `0xBC01`/`0xBC02`/`0xBC03` anti-tabrakan).
  - `windows_runtime::handle_table::HandleEntry::IoCompletionPort(IocpId)`.
  - `windows_runtime::symbol_registry::SymbolRegistry::wave_four_c()` (**977 nama + 90 ordinal**: seluruh Wave 4A + 87 nama baru + 12 ordinal `wldap32.dll`: `#22, #30, #32, #33, #35, #45, #50, #60, #143, #200, #211, #217`).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/windows-runtime/src/iocp_types.rs`:
  - `completion_queue_fifo_preserves_order_and_tracks_empty_transitions`: push 2 paket, pop 1 (`!is_empty()`), pop ke-2 (`is_empty()`), pop lagi (`None`) (Review Focus #2).
- `crates/windows-runtime/src/crypto_types.rs`:
  - `crypto_types_parses_algorithms_chaining_modes_and_digest_lengths`: verifikasi `SHA256` (32B), `SHA384` (48B), `SHA512` (64B), `SHA1` (20B), `MD5` (16B), `AES` (`None`), `ChainingModeCBC`, `ChainingModeGCM`, serta penolakan nama tak dikenal (Review Focus #1).
- `crates/windows-runtime/src/symbol_registry.rs`:
  - `symbol_registry_wave_four_c_resolves_all_977_named_and_90_ordinals_without_duplicates`: verifikasi `wave_four_c().entries().len() == 977`, `ordinal_entries().len() == 90`, nol duplikat `(library, name)` / `(library, ordinal)`, dan sampel resolusi tiap DLL baru (`avrt.dll`, `psapi.dll`, `rpcrt4.dll`, `propsys.dll`, `mfplat.dll`, `bcrypt.dll`, `winhttp.dll!WinHttpCrackUrl`, `advapi32.dll!EventRegister`, `wldap32.dll!#143`) (Review Focus #4).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p windows-runtime -- completion_queue_fifo crypto_types_parses symbol_registry_wave_four_c`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `iocp_types.rs`, `crypto_types.rs`, `wave4c_symbols.rs`, `HandleEntry::IoCompletionPort`, `SymbolRegistry::wave_four_c()`, dan re-export `lib.rs`**

- Pastikan seluruh tabel besar memakai `pub static`.

- [ ] **Step 4: Verifikasi test, Miri tertarget, dan Clippy `windows-runtime`**

Run:
```bash
cargo test -p windows-runtime && \
cargo +nightly miri test -p windows-runtime -- iocp_types crypto_types handle_table symbol_registry_wave_four_c && \
cargo clippy -p windows-runtime --all-targets -- -D warnings
```
Expected: 100% PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/
git commit -m "feat(windows-runtime): add IOCP queue, BCrypt crypto types, and Wave 4C symbol registry (977 named + 90 ordinals)"
```

---

### Task 2: `linux-host` — IOCP 100% NTSync-Only, Threadpool/TimerQueue, & 45 Simbol `kernel32.dll` Wave 4C

**Files:**
- Create: `crates/linux-host/src/iocp_threadpool_api.rs` (IOCP NTSync-only, Threadpool/TimerQueue/WaitableTimer, `InitOnceExecuteOnce`, `SignalObjectAndWait`, `CreateProcessA`, file/path/disk/system/heap/string APIs, dan 8 cold traced stubs)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi `pub mod iocp_threadpool_api;`)
- Modify: `crates/linux-host/src/win64_api.rs` (tambah `iocp_table` di `RuntimeState`, tangani `HandleEntry::IoCompletionPort` di `close_handle_inner`, `Drop`, `wait`, `duplicate_handle`)
- Modify: `crates/linux-host/src/kernel32_wave3a.rs` (rutekan seluruh 45 simbol baru `kernel32.dll` ke `iocp_threadpool_api::resolve_kernel32_wave4c_symbol`)

**Interfaces:**
- Consumes: Task 1 (`IocpId`, `CompletionPacket`, `CompletionQueue`, `HandleEntry::IoCompletionPort`), `LinuxNtSyncDevice`, `ThreadSpawner`
- Produces:
  - `iocp_threadpool_api::IocpTable` (setiap port memegang `CompletionQueue` + 1 manual-reset `NtSyncObjectId`, dibersihkan pada `close_port` dan `Drop`).
  - `iocp_threadpool_api::resolve_kernel32_wave4c_symbol(name: &str) -> Option<VirtualAddress>` yang mencakup tepat seluruh 45 simbol `kernel32.dll` Wave 4C.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/linux-host/src/iocp_threadpool_api.rs`:
  - `iocp_ntsync_fifo_post_get_keeps_event_signaled_until_empty_then_times_out`: buat port via `CreateIoCompletionPort`, post 2 paket berbeda, pop paket 1 (verifikasi key/bytes/overlapped), pop paket 2 dengan `timeout = 0` (wajib langsung berhasil!), pop ke-3 dengan `timeout = 10` (wajib gagal `WAIT_TIMEOUT = 258`), lalu `CloseHandle` (Review Focus #2).
  - `kernel32_wave4c_init_once_timer_queue_disk_and_all_45_symbols_resolve`: verifikasi seluruh 45 nama simbol meresolusi non-nol, `InitOnceExecuteOnce` mengeksekusi callback tepat sekali dengan context & output, `CreateWaitableTimerW` mengembalikan handle valid dan bisa ditutup, `GetDiskFreeSpaceW` mengembalikan nilai positif non-nol, `lstrcmpiA` & `lstrcpyA` akurat, dan `IsWow64Process` menulis `0` (native 64-bit).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- iocp_ntsync_fifo kernel32_wave4c_init_once`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `iocp_threadpool_api.rs` dan hubungkan ke `win64_api.rs` & `kernel32_wave3a.rs`**

- **Kunci keamanan deadlock IOCP:** Saat `GetQueuedCompletionStatus` menunggu pada event `/dev/ntsync`, ambil `NtSyncObjectId` di bawah lock lalu lepas `FutexLock<RuntimeState>` sebelum memanggil `ntsync.wait_single(event_id, timeout_ms)`, lalu kunci lagi untuk `pop()` (dan reset event hanya ketika `queue.is_empty()` setelah `pop()`).
- Untuk `QueueUserWorkItem` dan `CreateTimerQueueTimer`: gunakan `state.thread_spawner` (atau `RAW_CLONE_SPAWNER`) lewat infrastruktur `ThreadManager` yang sudah memasang `GS` TEB & `HostTebPage` agar callback guest aman memanggil API Win64 / Vulkan / OpenSSL.
- Pastikan seluruh unit test baru yang memasang `ActiveRuntimeGuard` mengunci `ACTIVE_RUNTIME_TEST_LOCK` terlebih dahulu!

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add NTSync-only IOCP, Threadpool/TimerQueue, and 45 Wave 4C kernel32 APIs"
```

---

### Task 3: `linux-host` — Trait `CryptoProvider` + `bcrypt.dll` (11), `advapi32.dll` (+13), 5 Modul Tipis (`avrt`/`psapi`/`rpcrt4`/`propsys`/`mfplat`), `wldap32` (+12 Ordinal), & `opengl32` (+3)

**Files:**
- Create: `crates/linux-host/src/crypto_provider.rs` (`CryptoProvider` trait `#![no_std]`, `set_crypto_provider`, tabel handle `BCryptAlgHandle`/`BCryptHashHandle`/`BCryptKeyHandle`, dan 11 fungsi `bcrypt.dll`)
- Create: `crates/linux-host/src/thin_modules_wave4c.rs` (5 modul builtin baru: `avrt.dll` `0x1E`, `psapi.dll` `0x1F` pembaca `/proc/self/statm`, `rpcrt4.dll` `0x20` `UuidCreate` UUID v4 via `sys_getrandom`, `propsys.dll` `0x21`, `mfplat.dll` `0x22`)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi & re-export `CryptoProvider`, `CryptoProviderError`, `set_crypto_provider`, 5 konstanta `BUILTIN_*_HANDLE`)
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (rutekan 11 simbol `bcrypt.dll` ke `crypto_provider.rs`; tambah 3 Registry `RegDeleteValueW`/`RegEnumKeyExA`/`RegOpenKeyW`, 3 ETW `EventRegister`/`EventUnregister`/`EventWrite`, 7 legacy CryptoAPI traced stubs per Keputusan 2A, dan 12 ordinal `wldap32.dll`)
- Modify: `crates/linux-host/src/media_stubs_wave3b.rs` (tambah 3 traced stub `opengl32.dll`: `glBindTexture`, `glGetIntegerv`, `glTexSubImage2D`)
- Modify: `crates/linux-host/src/image_loader.rs` (tambah `pub crypto_provider: Option<&'static dyn CryptoProvider>` di `RunnerOptions`, panggil `set_crypto_provider`, dan daftarkan 5 modul builtin baru `avrt`/`psapi`/`rpcrt4`/`propsys`/`mfplat`)

**Interfaces:**
- Consumes: Task 1 (`CryptoAlgorithm`, `CipherChainingMode`, `BCryptAlgHandle`, `BCryptHashHandle`, `BCryptKeyHandle`, `BCryptAuthCipherModeInfoLayout`, `parse_bcrypt_algorithm`, `parse_bcrypt_chaining_mode`)
- Produces:
  - `linux_host::crypto_provider::{CryptoProvider, CryptoProviderError, set_crypto_provider}`:
    - `fn hash_oneshot(&self, alg: CryptoAlgorithm, data: &[u8], out: &mut [u8]) -> Result<usize, CryptoProviderError>`
    - `fn hmac_oneshot(&self, alg: CryptoAlgorithm, key: &[u8], data: &[u8], out: &mut [u8]) -> Result<usize, CryptoProviderError>`
    - `fn aes_encrypt(&self, mode: CipherChainingMode, key: &[u8], iv_or_nonce: &[u8], aad: &[u8], plaintext: &[u8], pkcs7_pad: bool, out: &mut [u8], tag_out: Option<&mut [u8]>) -> Result<usize, CryptoProviderError>`
  - `linux_host::image_loader::RunnerOptions::crypto_provider: Option<&'static dyn CryptoProvider>`.
  - 5 modul builtin terdaftar otomatis: `avrt.dll` (`0x1E`), `psapi.dll` (`0x1F`), `rpcrt4.dll` (`0x20`), `propsys.dll` (`0x21`), `mfplat.dll` (`0x22`).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/linux-host/src/crypto_provider.rs`:
  - `bcrypt_state_machine_validates_handles_buffers_and_delegates_to_provider`: pakai mock `CryptoProvider` statis, uji `BCryptOpenAlgorithmProvider("SHA256", 0)` → `BCryptGetProperty("HashDigestLength")` == 32 → `BCryptCreateHash` → `BCryptHashData` (2 chunk) → `BCryptFinishHash` → `BCryptDestroyHash` → `BCryptCloseAlgorithmProvider`; uji HMAC flag (`0x8`), AES `SetProperty("ChainingMode", "ChainingModeGCM")` + `BCryptGenerateSymmetricKey` + `BCryptEncrypt` query ukuran & penolakan handle invalid (`0xC000_0008`), buffer output kurang (`0xC000_0023`), dan CBC non-kelipatan-16 tanpa padding (`0xC000_0206`) (Review Focus #1).
- `crates/linux-host/src/thin_modules_wave4c.rs`:
  - `thin_modules_wave4c_psapi_statm_uuid_v4_and_all_resolvers_work`: verifikasi `GetProcessMemoryInfo` (`cb = 72`, `working_set_size > 0`, tolak `cb < 72`), `UuidCreate` (bit versi 4 `(b[7] >> 4) == 4` & variant RFC 4122 `(b[8] & 0xC0) == 0x80`, 2 panggilan berbeda), `AvSetMmThreadCharacteristicsA`/`AvRevertMmThreadCharacteristics`, `PropVariantToStringAlloc`, dan 6 simbol `mfplat.dll`.
- `crates/linux-host/src/os_builtins_wave3a.rs`:
  - `os_builtins_wave4c_resolves_etw_registry_crypto_stubs_and_12_wldap32_ordinals`: verifikasi seluruh 13 simbol baru `advapi32.dll` (termasuk `EventRegister` mengembalikan `0` / `ERROR_SUCCESS` dan menulis handle non-nol ke `*RegHandle`), 11 simbol `bcrypt.dll`, dan 12 ordinal baru `wldap32.dll` (Review Focus #4).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- bcrypt_state_machine thin_modules_wave4c os_builtins_wave4c`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `crypto_provider.rs`, `thin_modules_wave4c.rs`, perluasan `os_builtins_wave3a.rs`/`media_stubs_wave3b.rs`/`image_loader.rs`/`lib.rs`**

- Pastikan `BCryptCreateHash` & `BCryptGenerateSymmetricKey` mendukung baik `pbHashObject`/`pbKeyObject` non-null maupun null (menyimpan state secara aman di tabel ter-lock milik `crypto_provider.rs`, nol transmute buffer guest).
- Pastikan `EventRegister` mengembalikan `0` (`ERROR_SUCCESS`) dan menulis handle sintetis non-nol (`1`) ke parameter `RegHandle` (`*mut u64`) agar pemanggil tidak pernah menganggap gagal atau memanggil pointer tak terinisialisasi.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add CryptoProvider, BCrypt APIs, 5 thin builtin DLLs, ETW, and wldap32/opengl32 Wave 4C symbols"
```

---

### Task 4: `wayland-runner` & `executable-runner` — `OpenSslCryptoProvider`, `WinHttpCrackUrl`, `USER32` (+3), & `SymbolRegistry::wave_four_c()`

**Files:**
- Modify: `crates/wayland-runner/src/net_crypto_hooks.rs` (tambah `OpenSslCryptoProvider` + `OPENSSL_CRYPTO_PROVIDER` memakai `dlopen("libcrypto.so.3"/".4")`)
- Modify: `crates/wayland-runner/src/winhttp_api.rs` (implementasi `WinHttpCrackUrl` + `UrlComponentsWLayout` 104B)
- Modify: `crates/wayland-runner/src/user32_api.rs` (implementasi `EnumThreadWindows`, `SendMessageCallbackW`, `wvsprintfA`)
- Modify: `crates/wayland-runner/src/main.rs` (pasang `crypto_provider: Some(&net_crypto_hooks::OPENSSL_CRYPTO_PROVIDER)` di `RunnerOptions`, ganti `inspect` ke `SymbolRegistry::wave_four_c()`)
- Modify: `crates/executable-runner/src/main.rs` (ganti `inspect` ke `SymbolRegistry::wave_four_c()`, sekalian rapikan indentasi `driver_mode,`)

**Interfaces:**
- Consumes: Task 1–3 (`CryptoProvider`, `CryptoAlgorithm`, `CipherChainingMode`, `RunnerOptions::crypto_provider`, `SymbolRegistry::wave_four_c()`)
- Produces:
  - `wayland_runner::net_crypto_hooks::OPENSSL_CRYPTO_PROVIDER` (SHA-256/384/512/SHA-1/MD5, HMAC, AES-128/192/256 CBC & GCM nyata via OpenSSL `libcrypto`).
  - `winhttp.dll!WinHttpCrackUrl`, `user32.dll!{EnumThreadWindows, SendMessageCallbackW, wvsprintfA}`.
  - `win64-runner inspect` & `win64-wayland-runner inspect` menggunakan `SymbolRegistry::wave_four_c()`.

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/wayland-runner/src/net_crypto_hooks.rs`:
  - `openssl_crypto_provider_matches_nist_sha256_rfc4231_hmac_and_aes_cbc_gcm`: verifikasi `hash_oneshot(Sha256, b"abc")` == `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`, `hmac_oneshot(Sha256, &[0x0bu8; 20], b"Hi There")` == `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`, AES-128-CBC (dengan PKCS7 padding & tanpa padding), dan AES-256-GCM menghasilkan ciphertext + 16-byte auth tag non-nol (Review Focus #1).
- `crates/wayland-runner/src/winhttp_api.rs`:
  - `winhttp_crack_url_supports_zero_copy_and_copy_modes_and_rejects_bad_urls`: uji `https://api.example.com:8443/v1/login?k=1` pada mode zero-copy (`ptr == null, len > 0`) dan mode copy (`ptr != null, len > 0`), uji default port `443`/`80`, penolakan `dwStructSize != 104`, penolakan `ftp://...` (`ERROR_WINHTTP_INVALID_URL`), serta `ERROR_INSUFFICIENT_BUFFER` saat buffer host terlalu kecil (Review Focus #3).
- `crates/wayland-runner/src/user32_api.rs`:
  - `user32_wave4c_enum_thread_windows_send_callback_and_wvsprintf_a`: verifikasi resolusi ke-3 simbol baru, `wvsprintfA` memformat `"id=%d hex=%x str=%s"` dari array argumen 64-bit `va_list` dengan batas aman dan null-termination, dan `EnumThreadWindows` memanggil callback untuk jendela terdaftar.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner -- openssl_crypto_provider_matches winhttp_crack_url_supports user32_wave4c_enum_thread`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `OpenSslCryptoProvider`, `WinHttpCrackUrl`, 3 simbol `user32.dll`, dan wiring di kedua runner**

- Pada `OpenSslCryptoProvider`: gunakan `EVP_MD_CTX_new`/`EVP_DigestInit_ex`/`EVP_DigestUpdate`/`EVP_DigestFinal_ex`/`EVP_MD_CTX_free` untuk hash, `HMAC` untuk HMAC, dan `EVP_CIPHER_CTX_new`/`EVP_EncryptInit_ex`/`EVP_CIPHER_CTX_set_padding`/`EVP_CIPHER_CTX_ctrl` (`EVP_CTRL_GCM_SET_IVLEN = 0x9`, `EVP_CTRL_GCM_GET_TAG = 0x10`) untuk AES-CBC/GCM — memakai handle `DynamicLibrary` yang sudah ada di `net_crypto_hooks.rs`.

- [ ] **Step 4: Verifikasi seluruh test `wayland-runner`, `executable-runner`, dan Clippy workspace**

Run:
```bash
cargo test -p wayland-runner && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/wayland-runner/ crates/executable-runner/
git commit -m "feat(m4-wave4c): add OpenSslCryptoProvider, WinHttpCrackUrl, user32 extras, and wave_four_c inspect"
```

---

### Task 5: Fixture PE64 Wave 4C + E2E Tests & Gerbang `0 Missing` OS pada 4 SDK Login + 9 Plugin Gameplay

**Files:**
- Create: `fixtures/windows-m4/bcrypt_m4.def`, `fixtures/windows-m4/winhttp_m4.def`, `fixtures/windows-m4/rpcrt4_m4.def`, `fixtures/windows-m4/psapi_m4.def`, `fixtures/windows-m4/wave4c_sdk_gameplay_test.c`
- Modify: `fixtures/windows-m4/kernel32_m4.def` (tambah `CreateIoCompletionPort`, `PostQueuedCompletionStatus`, `GetQueuedCompletionStatus`, `InitOnceExecuteOnce`, `CreateTimerQueue`, `CreateTimerQueueTimer`, `DeleteTimerQueueTimer`, `Sleep`, `GetTickCount64`)
- Modify: `fixtures/windows-m4/build_m4_fixtures.sh` (bangun juga `wave4c_sdk_gameplay_test.exe`)
- Modify: `crates/executable-runner/tests/end_to_end.rs` (tambah `wave_four_c_crypto_iocp_timer_winhttp_and_thin_dlls_pass_e2e` dan `wave_four_c_inspect_four_login_sdks_and_nine_gameplay_plugins_has_zero_os_missing`)

**Interfaces:**
- Consumes: Task 1–4 (`OpenSslCryptoProvider`, `bcrypt.dll`, IOCP NTSync-only, `InitOnceExecuteOnce`, TimerQueue, `WinHttpCrackUrl`, `UuidCreate`, `GetProcessMemoryInfo`, `SymbolRegistry::wave_four_c()`)
- Produces:
  - `fixtures/windows-m4/build/wave4c_sdk_gameplay_test.exe` mencetak `PASS: wave4c-complete` + exit `0`.
  - E2E gate `0` OS missing pada seluruh 13 DLL HSR (4 SDK login + 9 plugin gameplay) saat direktori HSR tersedia di mesin.

- [ ] **Step 1: Buat `.def` baru, `wave4c_sdk_gameplay_test.c`, perbarui `build_m4_fixtures.sh`, lalu bangun fixture**

Run: `bash fixtures/windows-m4/build_m4_fixtures.sh`
Expected: `wave4c_sdk_gameplay_test.exe` terbangun bersih tanpa warning.

- [ ] **Step 2: Tambah 2 E2E test di `crates/executable-runner/tests/end_to_end.rs`**

- `wave_four_c_crypto_iocp_timer_winhttp_and_thin_dlls_pass_e2e`: jalankan `win64-wayland-runner run fixtures/windows-m4/build/wave4c_sdk_gameplay_test.exe`, verifikasi exit `0` dan stdout memuat `SHA256_OK=1`, `HMAC_OK=1`, `AES_OK=1`, `IOCP_OK=1`, `TIMER_OK=1`, `URL_OK=1`, `UUID_OK=1`, `PSAPI_OK=1`, `PASS: wave4c-complete`.
- `wave_four_c_inspect_four_login_sdks_and_nine_gameplay_plugins_has_zero_os_missing`: periksa seluruh 13 DLL target di `/mnt/SSD_Data/GAME/HSR` (skip bersih bila direktori tidak ada); untuk setiap baris `[MISSING] ` pada output `win64-runner inspect`, pastikan hanya `dxgi.dll!CreateDXGIFactory` atau `d3d11.dll!D3D11CreateDevice` — **0** simbol OS hilang (Review Focus #4).

- [ ] **Step 3: Build release workspace, jalankan seluruh test workspace & Clippy**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: 100% PASS, 0 warning.

- [ ] **Step 4: Commit Task 5**

```bash
git add fixtures/windows-m4/ crates/executable-runner/tests/end_to_end.rs
git commit -m "test(m4-wave4c): add BCrypt/IOCP/Timer/WinHttp E2E fixture and 0-OS-missing gate on 13 SDK/gameplay DLLs"
```

---

### Task 6: Uji Boot Live `StarRail.exe` (15s → 60s), Triage Menuju DX11 Wayland / `mhypbase.dll` / Login Native, Laporan Wave 4C & M4, & Final Review `pro`

**Files:**
- Modify (sesuai temuan empiris live): file terkait di `crates/linux-host/src/` dan/atau `crates/wayland-runner/src/` (maks 2 iterasi TDD RED→GREEN terfokus, nol hardcode nama game)
- Create: `docs/superpowers/reports/2026-12-29-milestone4-wave4c-report.md`

**Interfaces:**
- Consumes: Task 1–5 (seluruh 977 nama + 90 ordinal, `EventRegister`, `OpenSslCryptoProvider`, IOCP NTSync, Virtual SCM, `DeviceNamespace`, frame-based SEH)
- Produces:
  - Hasil empiris live `StarRail.exe` (15s → 60s) dengan DXVK v3.2.1 + `--driver-mode=safe` + `--trace-loader`, termasuk status jendela Wayland DX11, jejak `[SCM]`/`[DEVIO]` `mhypbase.dll`, dan evaluasi jujur gerbang playable M4 vs batas M5 (1A / CEF).
  - Laporan Wave 4C + verifikasi penuh workspace + Miri + audit `AGENTS.md` + final review `pro`.

- [ ] **Step 1: Jalankan uji boot live `StarRail.exe` 15 detik dengan DXVK v3.2.1 + `--driver-mode=safe` + `--trace-loader`**

```bash
rm -rf /tmp/hsr_m4_prefix && mkdir -p /tmp/hsr_m4_prefix/drive_c/windows/system32 && \
cp -f /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/dxgi.dll \
      /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/d3d11.dll \
      /tmp/hsr_m4_prefix/drive_c/windows/system32/ && \
timeout 15s env WIN64_PREFIX=/tmp/hsr_m4_prefix \
  WIN64_PARENT_PROCESS=steam.exe \
  BLOCK_FIRST_REQ=1 \
  STUB_WINTRUST=1 \
  ./target/release/win64-wayland-runner run \
  --driver-mode=safe \
  --drive=D=/mnt/SSD_Data/GAME/HSR \
  --trace-loader \
  --trace-module=dxgi,d3d11,advapi32,wintrust,ws2_32,winhttp \
  /mnt/SSD_Data/GAME/HSR/StarRail.exe > /tmp/hsr_m4_4c_15s.log 2>&1; echo "RC=$?"
```
Analisa `/tmp/hsr_m4_4c_15s.log`: cek apakah `EventRegister` menutup crash `unknown+0x0`, cek `[MSGBOX]`, `[SCM]`, `[DEVIO]`, `[CRASH]`, `[STUB]`, `[LOAD-MISS]`, `[PROC-MISS]`, dan DXVK/Wayland.

- [ ] **Step 2: Maks 2 iterasi TDD RED→GREEN terarah → uji 60 detik → pembersihan `/tmp` & cek 0 zombie**

- Untuk setiap root cause konkret dari log 15s (mis. pemanggil pointer null atau `SuspendThread`/`GetThreadContext` bila memblokir GC IL2CPP), tulis unit test reproduksi RED→GREEN, rebuild release, lalu uji ulang `15s` → `60s`.
- Periksa tidak ada proses zombie (`ps`), bersihkan `/tmp/hsr_m4_prefix` dan `/tmp/hsr_m4_*.log` (Review Focus #5).

- [ ] **Step 3: Jalankan gerbang kualitas penuh & audit statis `AGENTS.md`**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
readelf -d target/release/win64-runner | head -n 10
```
Verifikasi: 0 `#[allow]`, 0 `.unwrap()`/`.expect()` di 4 crate inti, 0 `std`/`libc`/`libcrypto`/grafis di 4 crate inti, 0 kebocoran `dolphin`/`shadow`.

- [ ] **Step 4: Tulis laporan Wave 4C, commit, dan jalankan final whole-branch review `pro`**

- Tulis `docs/superpowers/reports/2026-12-29-milestone4-wave4c-report.md` (metrik kualitas, hasil audit `0` OS missing pada 13 DLL target, kronologi live 15s→60s, jejak `[SCM]`/`[DEVIO]`/`[MSGBOX]`, dan penilaian jujur status gerbang M4 vs M5).
- Commit rencana + laporan + perbaikan live:
```bash
git add crates/ fixtures/windows-m4/ docs/superpowers/plans/2026-12-29-milestone4-wave4c-crypto-iocp-sdk-gameplay-playable.md docs/superpowers/reports/2026-12-29-milestone4-wave4c-report.md
git commit -m "feat(m4-wave4c): record live StarRail.exe Wave 4C verification and Milestone 4 status"
```
- Bangun paket review atas rentang `130b7f4..HEAD`, kirim ke reviewer independen `pro`, lalu lakukan 1 fix pass TDD untuk seluruh temuan Critical/Important.
