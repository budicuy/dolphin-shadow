# Milestone 3 — Wave 3B (Jaringan/TLS, `wintrust`, Message Loop Wayland, & Audio PipeWire/WASAPI) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menuntaskan seluruh subsistem jaringan/TLS, `wintrust`, Win32 message loop + input Wayland (`wl_seat`), dan audio COM WASAPI → PipeWire sehingga **4 biner inti HSR (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`)** serta plugin inti **`AkSoundEngine.dll`**, **`HYPass.dll`**, **`AccountPlatNative.dll`**, **`HoYoNetworkSDK.dll`**, dan **`HoYoSDKNetworkFallback.dll`** mencapai **0 missing simbol OS Wave 3B**.

**Architecture:** Logika domain murni bebas syscall (`MsgLayout` 48B, `MessageQueue` per-thread inline-first, `KeyStateTable` 256 tombol, pemetaan PEM→DER CA bundle, klasifikasi loopback/non-loopback `IpEndpoint`, serta `SymbolRegistry::wave_three_b()` dengan **303 simbol tambahan**: 259 bernama + 44 ordinal) ditempatkan di `windows-runtime` (`#![no_std]`, lulus Miri). Socket mentah `ws2_32` + `BLOCK_FIRST_REQ=1`, pembacaan CA store `crypt32`, `wintrust` + `STUB_WINTRUST=1`, `winmm` timer, serta stub terinstrumentasi `hid`/`imm32`/`opengl32` berada di `linux-host` (`#![no_std]`, raw Linux syscalls, nol `libc`). Integrasi `glibc`/`dlopen` (`DnsResolver`, `CryptoVerifier` via `libcrypto.so.3`/`.4`, `winhttp.dll` sync+async via `libssl.so.3`/`.4`, `wl_seat` → `WndProc`, serta `ole32`/`oleaut32` + WASAPI COM → `libpipewire-0.3.so.0` dengan SPSC ring buffer) berada di `crates/wayland-runner`.

**Tech Stack:** Rust (`#![no_std]` pada 4 crate inti + `std`/`dlopen` hanya di `crates/wayland-runner`), `smallvec`, Linux socket syscalls (`socket`/`connect`/`bind`/`listen`/`accept4`/`sendto`/`recvfrom`/`setsockopt`/`getsockopt`/`getsockname`/`getpeername`/`shutdown`/`poll`), `/dev/ntsync`, `libwayland-client.so.0` (`wl_seat`/`wl_keyboard`/`wl_pointer` versi ter-bind ≤ 5), `libpipewire-0.3.so.0`, `libssl.so.3`/`.4`, `libcrypto.so.3`/`.4`, `/etc/ssl/certs/ca-certificates.crt`, `clang` + `lld-link` freestanding untuk fixture PE64 Wave 3B, Miri nightly, Clippy `-D warnings`.

**Spec:** `docs/superpowers/specs/2026-12-29-milestone3-starrail-design.md` (commit `8841770`)

## Global Constraints

- **Isolasi Repositori:** Dilarang memodifikasi atau menyalin kode dari repositori saudara `dolphin-proton`.
- **Penamaan & Header Copyright:** Setiap berkas `.rs` wajib diawali persis baris 1 `// Copyright (c) budicuy by dolphin developer 2026`. Nol kata `dolphin` atau `shadow` (case-insensitive) di kode, komentar (selain baris 1), `Cargo.toml`, nama binary, maupun output CLI.
- **Lint & Keamanan Memori:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`, nol `.expect()`, `dead_code = "deny"`, `clippy -D warnings`, tanpa menambah `clippy::pedantic`.
- **Isolasi `#![no_std]` & Miri:** 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib tetap 100% `#![no_std]`, bebas `std`/`libc`/`wayland`/`vulkan`/`pipewire`/`ssl`/`crypto`; `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test`. Nol penambahan crate eksternal di `Cargo.lock` (tetap *offline-clean*).
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]`, struct ABI `#[repr(C)]` fixed-width + `const` `size_of`/`offset_of!` asserts, fungsi `extern "win64"` fixed-width (tanpa `usize`/`isize`), `enum` pengganti parameter `bool` berderet, `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance (`map_addr` / `expose_provenance`), `SmallVec` inline-first, Linux kernel-doc + `// SAFETY:` di atas setiap blok `unsafe`.
- **Lingkup Target:** Sinkronisasi hanya `/dev/ntsync` (tanpa Fsync/Esync), grafis hanya Wayland (tanpa X11), tanpa hardcode nama game (`"StarRail.exe"`), dan jangan commit biner game/Windows/DXVK berhak cipta.
- **Aturan Opt-In Terkunci:**
  - `BLOCK_FIRST_REQ=1` / `--block-first-net-req` (keputusan user 2A): hanya menolak `connect`/`WSAConnect` pertama dan `send`/`WSASend` pertama pada socket TCP (`SOCK_STREAM`) non-loopback (mengabaikan `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, dan UDP/DNS) dengan `SOCKET_ERROR` (`-1`) + `WSAECONNREFUSED` (`10061`). `winhttp.dll` tidak berbagi gerbang ini.
  - `STUB_WINTRUST=1` / `--stub-wintrust`: `CryptCATAdminEnumCatalogFromHash` → `(HCATINFO)1`, `CryptCATAdminReleaseCatalogContext` → `1` (`TRUE`), `CryptCATCatalogInfoFromContext` → `1` (`TRUE`) dengan path katalog valid. Saat nonaktif, mengembalikan kegagalan default tanpa bypass.

## Review Focus

1. **`BLOCK_FIRST_REQ=1` tidak boleh "habis" oleh loopback atau UDP/DNS:** Panggilan `connect`/`send` ke `127.0.0.1`, `::1`, `::ffff:127.0.0.1`, atau socket `SOCK_DGRAM` (DNS) tidak boleh mengonsumsi `FIRST_CONNECT_BLOCKED` / `FIRST_SEND_BLOCKED`; baru panggilan TCP non-loopback pertama yang gagal `WSAECONNREFUSED`, lalu panggilan ke-2 dst. diteruskan normal ke kernel Linux. *(Diuji di Task 2 & Task 6.)*
2. **Versi & ABI listener `wl_seat`/`wl_keyboard`/`wl_pointer`:** `wl_pointer` versi > 5 menambahkan event baru (`frame` v5, `axis_source` v5, ..., `warp` v11); mengikat `wl_seat` tanpa menjepit versi `min(advertised, 5)` akan membuat `libwayland-client` melompat ke pointer fungsi di luar struct listener (SIGSEGV). *(Diuji di Task 5.)*
3. **Reentransi & keamanan thread pada `WINHTTP_FLAG_ASYNC` serta `WndProc`:** Callback `WINHTTP_STATUS_CALLBACK` (`extern "win64"`) yang dieksekusi di worker thread wajib memasang `HostTebPage`/`GS` (`ThreadContext`) sebelum memanggil kode guest agar `GetLastError`/TLS/`gs:[0x58]` tidak crash; dan `DispatchMessageW`/`SendMessageW` tidak boleh menahan mutex `USER32`/`WAYLAND_CONN` saat masuk ke `WndProc` guest (mencegah deadlock jika `WndProc` memanggil balik `GetWindowLongPtrW`/`DefWindowProcW`). *(Diuji di Task 3 & Task 5.)*
4. **Audio PipeWire tanpa daemon (headless/CI) & thread RT bebas mutex:** `IAudioClient`/`IAudioRenderClient` wajib memakai SPSC ring buffer bebas mutex pada callback `process` PipeWire agar tidak terjadi xrun/deadlock, serta otomatis jatuh ke *silent timer sink* apabila `libpipewire-0.3.so.0` atau daemon PipeWire tidak tersedia tanpa panic/crash. *(Diuji di Task 4 & Task 6.)*
5. **Pasangan alokasi `CoTaskMemAlloc`/`CoTaskMemFree` dan batas buffer/PEM `crypt32`:** `CoTaskMemFree` harus mampu membebaskan pointer hasil `SHGetKnownFolderPath` (yang dialokasikan via `win64_heap_alloc(PROCESS_HEAP_HANDLE, ...)`) serta `CoTaskMemAlloc`, dan parser PEM→DER CA `crypt32` harus menolak PEM terpotong/rusak/non-base64 tanpa panic atau overflow indeks. *(Diuji di Task 1, Task 2, & Task 4.)*

---

## Inventaris Simbol Wave 3B (Audit Aktual Baseline `760ef2e`)

Gabungan 4 biner inti HSR (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`) + plugin inti (`AkSoundEngine.dll`, `AccountPlatNative.dll`, `HYPass.dll`, `HoYoNetworkSDK.dll`, `HoYoSDKNetworkFallback.dll`):

| DLL | Handle Builtin | Inti | Extra Plugin | Total Baru | Catatan Kunci |
|---|---|---:|---:|---:|---|
| `ws2_32.dll` | `0x000A` | 50 | +3 (`WSAAccept`, `#55`, `#56`) | **53** | 35 ordinal (`#1..#23, #51, #52, #55, #56, #57, #103, #108, #111, #112, #115, #116, #151`) + `BLOCK_FIRST_REQ=1` + hook `DnsResolver` |
| `crypt32.dll` | `0x000B` | 21 | +3 | **24** | Bundle CA Linux + PEM→DER murni + hook `CryptoVerifier` (`libcrypto.so.3`/`.4`) |
| `wintrust.dll` | `0x000C` | 9 | 0 | **9** | Flag opt-in `STUB_WINTRUST=1` |
| `winmm.dll` | `0x0010` | 23 | 0 | **23** | `timeGetTime`/`timeBeginPeriod`/`timeEndPeriod` nyata + `waveOut*`/`waveIn*` traced stub |
| `hid.dll` | `0x0017` | 14 | 0 | **14** | Traced stub (siap diperluas di Wave 3C bila dibutuhkan) |
| `imm32.dll` | `0x0018` | 8 | 0 | **8** | Stub IME aman (`ImmGetContext` → `0`, `ImmAssociateContext` → `0`) |
| `opengl32.dll` | `0x0019` | 6 | 0 | **6** | Traced stub (`wgl*`) |
| `user32.dll` | `0x0006` | 110 | +1 (`CallWindowProcW`) | **111** | Message loop penuh + `wl_seat` → `WndProc` + raw input + stub dialog/clipboard |
| `gdi32.dll` | `0x0007` | 12 | 0 | **12** | GDI dasar + `GetDeviceCaps` (resolusi `wl_output`) + traced stub |
| `ole32.dll` | `0x001A` | 14 | 0 | **14** | COM dasar + `CoTaskMem*` + **WASAPI → `libpipewire-0.3.so.0`** |
| `oleaut32.dll` | `0x001B` | 9 | 0 | **9** | 9 ordinal (`#2, #4, #6, #7, #8, #9, #12, #23, #24` — `SysAllocString`/`SysFreeString`/`Variant*`) |
| `winhttp.dll` | `0x001C` | 1 | +19 (`HYPass.dll`) | **20** | Sync HTTP/1.1+HTTPS + **`WINHTTP_FLAG_ASYNC`** via `libssl.so.3`/`.4` |

*(Total Wave 3B baru: **303 simbol** — 259 bernama + 44 ordinal. Total registri setelah Wave 3B: **861 simbol bernama + 60 ordinal**.)*

---

## Peta Berkas Wave 3B

- **Modifikasi & Penambahan `crates/windows-runtime/` (`#![no_std]`, Miri-verified):**
  - `src/window_types.rs` — `MsgLayout` (48B), `PointLayout` (8B), `MessageQueue` (ring buffer inline `[MsgLayout; 64]`), `KeyStateTable` (256 tombol), konstanta `WM_*`/`VK_*`/`PM_*`.
  - `src/net_types.rs` *(baru)* — `SocketHandle`, `WsaError`, `IpKind` (`Loopback`/`NonLoopback`), `FirstRequestGate` (gerbang atomik satu kali 2A murni Miri-testable), `classify_sockaddr_ipv4`, `classify_sockaddr_ipv6`.
  - `src/cert_pem.rs` *(baru)* — parser PEM `-----BEGIN CERTIFICATE-----` → DER inline-first + dekoder Base64 ketat anti-input-rusak + `CaStore`.
  - `src/wave3b_symbols.rs` *(baru)* — `WAVE_THREE_B_EXTRA_SYMBOLS` (259 bernama) & `WAVE_THREE_B_ORDINALS` (44 ordinal `ws2_32` + `oleaut32`).
  - `src/symbol_registry.rs` — `SymbolId::{WaveThreeB, WaveThreeBOrdinal}`, `WAVE_THREE_B_SYMBOLS`, `WAVE_THREE_B_ALL_ORDINALS`, `SymbolRegistry::wave_three_b()`.
  - `src/lib.rs`, `src/nt_types.rs`, `src/handle_table.rs` — `SocketFd(i32)`, `HandleEntry::Socket(SocketFd)` (bila perlu untuk `CloseHandle`/`DuplicateHandle`), ekspor modul baru.
- **Modifikasi & Penambahan `crates/linux-host/` (`#![no_std]`, nol `libc`):**
  - `src/syscall.rs` — raw Linux socket syscalls (`sys_socket`, `sys_connect`, `sys_bind`, `sys_listen`, `sys_accept4`, `sys_sendto`, `sys_recvfrom`, `sys_setsockopt`, `sys_getsockopt`, `sys_getsockname`, `sys_getpeername`, `sys_shutdown`, `sys_poll`).
  - `src/ws2_32_api.rs` *(baru)* — `BUILTIN_WS2_32_HANDLE` (`0x000A`), `DnsResolver` trait, seluruh 53 simbol `ws2_32.dll` (nama + 35 ordinal `#1..#151`), `FirstRequestGate` terhubung ke `CompatOptions::block_first_net_req`.
  - `src/crypto_wintrust_api.rs` *(baru)* — `BUILTIN_CRYPT32_HANDLE` (`0x000B`), `BUILTIN_WINTRUST_HANDLE` (`0x000C`), `CryptoVerifier` trait, pembaca bundle CA sistem Linux (`/etc/ssl/certs/ca-certificates.crt` + fallback distro), 24 simbol `crypt32.dll`, dan 9 simbol `wintrust.dll` (`STUB_WINTRUST=1`).
  - `src/media_stubs_wave3b.rs` *(baru)* — `BUILTIN_WINMM_HANDLE` (`0x0010`), `BUILTIN_HID_HANDLE` (`0x0017`), `BUILTIN_IMM32_HANDLE` (`0x0018`), `BUILTIN_OPENGL32_HANDLE` (`0x0019`), `timeGetTime`/`timeBeginPeriod`/`timeEndPeriod` nyata + traced stub terinstrumentasi.
  - `src/dxvk_support_api.rs` / `src/os_builtins_wave3a.rs` — perbaikan minor `SetupDiGetClassDevsA` → `INVALID_HANDLE_VALUE` + ekspor helper `win64_heap_alloc`/`win64_heap_free` `pub` untuk `ole32!CoTaskMem*`.
  - `src/image_loader.rs` & `src/lib.rs` — tambah `dns_resolver` & `crypto_verifier` pada `RunnerOptions`, registrasi 6 builtin inti baru (`ws2_32`, `crypt32`, `wintrust`, `winmm`, `hid`, `imm32`, `opengl32` — 7 modul).
- **Modifikasi & Penambahan `crates/wayland-runner/` (`std` + `dlopen`):**
  - `src/net_crypto_hooks.rs` *(baru)* — `GlibcDnsResolver` (`getaddrinfo`/`getnameinfo`/`freeaddrinfo`) & `OpenSslCryptoVerifier` (`dlopen("libcrypto.so.3"/".4")`).
  - `src/winhttp_api.rs` *(baru)* — `BUILTIN_WINHTTP_HANDLE` (`0x001C`), `dlopen("libssl.so.3"/".4")`, HTTP/1.1 + HTTPS (chunked & redirect), `WINHTTP_FLAG_ASYNC` worker thread ber-`ThreadContext`/`GS` + `WINHTTP_STATUS_CALLBACK`.
  - `src/pipewire_audio.rs` *(baru)* — `dlopen("libpipewire-0.3.so.0")`, SPSC ring buffer lock-free (`F32` stereo 48 kHz default), fallback silent sink ber-timer bila daemon PipeWire tidak tersedia.
  - `src/ole_com_api.rs` *(baru)* — `BUILTIN_OLE32_HANDLE` (`0x001A`), `BUILTIN_OLEAUT32_HANDLE` (`0x001B`), COM dasar + `CoTaskMemAlloc`/`CoTaskMemFree` + `BSTR` (`oleaut32` 9 ordinal) + vtable WASAPI COM (`IMMDeviceEnumerator`, `IMMDevice`, `IAudioClient`, `IAudioRenderClient`).
  - `src/wayland_protocol.rs` & `src/wayland_client.rs` — bind `wl_seat` v≤5, listener `wl_keyboard` & `wl_pointer` (dengan seluruh callback v5 agar aman dari null/oob jump), antrean input event internal (`WaylandInputEvent`), non-blocking `poll` pada `wl_display_get_fd`.
  - `src/user32_api.rs` & `src/gdi32_api.rs` — perluas `user32.dll` (+111 simbol: `PeekMessageA/W`, `GetMessageA/W`, `TranslateMessage`, `DispatchMessageA/W`, `SendMessageA/W`, `CallWindowProcW`, `PostQuitMessage`, `ShowWindow`, `GetAsyncKeyState`, `GetKeyState`, `GetRawInput*`, `SetWindowLongPtr*`/`GetWindowLongPtr*`, tanpa menahan lock saat memanggil `WndProc`) & `gdi32.dll` (+12 simbol).
  - `src/main.rs` — daftarkan `ole32`, `oleaut32`, `winhttp`, injeksikan `GlibcDnsResolver` & `OpenSslCryptoVerifier`, ganti `inspect` ke `SymbolRegistry::wave_three_b()`.
- **Modifikasi `crates/executable-runner/`:**
  - `src/main.rs` — ganti `inspect` ke `SymbolRegistry::wave_three_b()`.
  - `tests/end_to_end.rs` — tambahkan test E2E Wave 3B.
- **Fixture & Laporan Wave 3B:**
  - `fixtures/windows-m3/wave3b_net_win_audio_test.c` + `.def` baru + perbarui `build_m3_fixtures.sh`.
  - `docs/superpowers/reports/2026-12-29-milestone3-wave3b-report.md`.

---

### Task 1: Fondasi `windows-runtime` Wave 3B — `MessageQueue`, `FirstRequestGate`, Parser PEM→DER CA, & `SymbolRegistry::wave_three_b()` (Miri-verified)

**Files:**
- Create: `crates/windows-runtime/src/net_types.rs`
- Create: `crates/windows-runtime/src/cert_pem.rs`
- Create: `crates/windows-runtime/src/wave3b_symbols.rs`
- Modify: `crates/windows-runtime/src/window_types.rs`
- Modify: `crates/windows-runtime/src/symbol_registry.rs`
- Modify: `crates/windows-runtime/src/lib.rs`

**Interfaces:**
- Consumes: `portable_executable::{ImportTable, SymbolLookup}`, `windows_runtime::symbol_registry::{OrdinalSymbolEntry, SymbolEntry, SymbolId, WAVE_THREE_A_SYMBOLS}`
- Produces:
  - `windows_runtime::window_types::{PointLayout, MsgLayout, MessageQueue, KeyStateTable, WM_NULL, WM_DESTROY, WM_CLOSE, WM_QUIT, WM_KEYDOWN, WM_KEYUP, WM_CHAR, WM_MOUSEMOVE, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_MOUSEWHEEL, WM_INPUT, PM_NOREMOVE, PM_REMOVE}` (`MsgLayout` 48B fixed-width + `const` asserts)
  - `windows_runtime::net_types::{IpKind, SocketProtocol, FirstRequestGate, classify_sockaddr_ipv4, classify_sockaddr_ipv6, WSAECONNREFUSED}` (`FirstRequestGate::should_block_connect(enabled: bool, proto: SocketProtocol, ip: IpKind) -> bool`, `should_block_send(enabled: bool, proto: SocketProtocol, ip: IpKind) -> bool`)
  - `windows_runtime::cert_pem::{PemError, parse_pem_certificates}` (inline-first `SmallVec` parser Base64 + boundary checks)
  - `windows_runtime::symbol_registry::{SymbolRegistry::wave_three_b, WAVE_THREE_B_SYMBOLS}` (861 simbol bernama + 60 ordinal)

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk seluruh komponen Task 1**

Tambahkan unit test:
- `window_types.rs`: `message_queue_fifo_peek_remove_quit_and_key_state_round_trip` (memverifikasi `size_of::<MsgLayout>() == 48`, `offset_of!(MsgLayout, message) == 8`, FIFO push/peek `PM_NOREMOVE` vs `PM_REMOVE`, spill > 64 item, serta `KeyStateTable` bit `0x8000` down & toggle `0x0001`).
- `net_types.rs`: `first_request_gate_ignores_loopback_and_udp_then_blocks_non_loopback_tcp_once` (menguji `127.0.0.1`, `::1`, `::ffff:127.0.0.1`, dan `SocketProtocol::Datagram` **tidak** mengonsumsi gerbang; panggilan TCP non-loopback pertama mengembalikan `true`, panggilan ke-2 mengembalikan `false`; saat `enabled = false` selalu `false`).
- `cert_pem.rs`: `parse_pem_certificates_decodes_valid_certs_and_rejects_truncated_or_bad_base64` (menguji 2 blok PEM valid → 2 DER persis, input tanpa header → kosong, blok tanpa `END` → `Err(PemError::Truncated)`, karakter base64 invalid → `Err(PemError::InvalidBase64)`).
- `symbol_registry.rs`: `symbol_registry_wave_three_b_resolves_all_named_and_ordinals_without_duplicates` (memverifikasi nol duplikat `(library, name)` dan `(library, ordinal)`, `resolve_ordinal("ws2_32.dll", 16)`, `resolve_ordinal("ws2_32.dll", 115)`, `resolve_ordinal("oleaut32.dll", 2)`, `resolve("winhttp.dll", "WinHttpSetStatusCallback")`, `resolve("ole32.dll", "CoCreateInstance")`).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p windows-runtime`
Expected: FAIL (modul `net_types`, `cert_pem`, `wave3b_symbols`, dan `MsgLayout` belum ada).

- [ ] **Step 3: Implementasikan `window_types`, `net_types`, `cert_pem`, `wave3b_symbols`, dan `SymbolRegistry::wave_three_b()`**

- Pastikan `WAVE_THREE_B_SYMBOLS` memakai `pub static` (menghindari `clippy::large_const_arrays` tanpa `#[allow]`).
- Hasilkan `crates/windows-runtime/src/wave3b_symbols.rs` langsung dari hasil audit JSON Wave 3B HSR (seluruh 259 simbol bernama baru + 44 ordinal: `ws2_32.dll` 35 ordinal + `oleaut32.dll` 9 ordinal) dengan nama kanonis Win64 pada setiap entri ordinal.

- [ ] **Step 4: Verifikasi unit test, Miri, dan Clippy untuk `windows-runtime`**

Run:
```bash
cargo test -p windows-runtime && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: Seluruh unit test & Miri PASS tanpa UB/leak, Clippy 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/
git commit -m "feat(windows-runtime): add MsgLayout queue, FirstRequestGate, PEM parser, and Wave 3B symbol registry"
```

---

### Task 2: `linux-host` — `ws2_32.dll` (53 simbol + `BLOCK_FIRST_REQ=1` + `DnsResolver`), `crypt32.dll` (24 simbol + `CryptoVerifier`), `wintrust.dll` (9 simbol + `STUB_WINTRUST=1`), & Stub Media (`winmm`, `hid`, `imm32`, `opengl32`)

**Files:**
- Modify: `crates/linux-host/src/syscall.rs` (tambah raw Linux socket syscalls + `PollFdLayout` 8B fixed-width)
- Create: `crates/linux-host/src/ws2_32_api.rs`
- Create: `crates/linux-host/src/crypto_wintrust_api.rs`
- Create: `crates/linux-host/src/media_stubs_wave3b.rs`
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (`SetupDiGetClassDevsA` → `INVALID_HANDLE_VALUE`)
- Modify: `crates/linux-host/src/win64_api.rs` (ekspor `pub fn win64_heap_alloc` / `win64_heap_free` + `pub fn set_process_compat_options` / `block_first_net_req` & `stub_wintrust`)
- Modify: `crates/linux-host/src/image_loader.rs` & `crates/linux-host/src/lib.rs` (`RunnerOptions::{dns_resolver, crypto_verifier}` + registrasi 7 builtin inti Wave 3B)

**Interfaces:**
- Consumes: Task 1 (`FirstRequestGate`, `IpKind`, `SocketProtocol`, `parse_pem_certificates`, `WSAECONNREFUSED`, `SymbolRegistry::wave_three_b()`), `CompatOptions`, `TracedStub`
- Produces:
  - `linux_host::ws2_32_api::{BUILTIN_WS2_32_HANDLE, DnsResolver, DnsAddressRecord, resolve_ws2_32_symbol, set_dns_resolver, set_block_first_req_enabled, reset_first_request_gate_for_test}` (seluruh 53 simbol termasuk 35 ordinal `#1..#151`)
  - `linux_host::crypto_wintrust_api::{BUILTIN_CRYPT32_HANDLE, BUILTIN_WINTRUST_HANDLE, CryptoVerifier, resolve_crypt32_symbol, resolve_wintrust_symbol, set_crypto_verifier, set_stub_wintrust_enabled, load_system_ca_der_certs}` (24 `crypt32` + 9 `wintrust`)
  - `linux_host::media_stubs_wave3b::{BUILTIN_WINMM_HANDLE, BUILTIN_HID_HANDLE, BUILTIN_IMM32_HANDLE, BUILTIN_OPENGL32_HANDLE, resolve_winmm_symbol, resolve_hid_symbol, resolve_imm32_symbol, resolve_opengl32_symbol}`

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk `ws2_32`, `crypt32`, `wintrust`, dan media stubs**

- `ws2_32_api.rs`:
  - `ws2_32_resolves_all_wave_three_b_names_and_thirty_five_ordinals`
  - `ws2_32_block_first_req_skips_loopback_tcp_and_blocks_first_non_loopback_once` (buat pasangan listener+client loopback TCP nyata, verifikasi `connect`/`send`/`recv` sukses saat `BLOCK_FIRST_REQ=1` tanpa menghabiskan gate, lalu verifikasi `connect` non-loopback pertama mengembalikan `-1` dengan `WSAGetLastError() == 10061` dan `send` pertama mengembalikan `-1` dengan `10061`).
- `crypto_wintrust_api.rs`:
  - `crypt32_loads_system_ca_bundle_and_wintrust_honors_opt_in_flag`: verifikasi `load_system_ca_der_certs()` menemukan > 1 sertifikat DER pada `/etc/ssl/certs/ca-certificates.crt`; saat `stub_wintrust = false`, `CryptCATAdminEnumCatalogFromHash` mengembalikan `0`; saat `stub_wintrust = true`, `CryptCATAdminEnumCatalogFromHash` → `1`, `CryptCATCatalogInfoFromContext` → `1` + path non-kosong, `CryptCATAdminReleaseCatalogContext` → `1`.
- `media_stubs_wave3b.rs`:
  - `media_stubs_wave3b_resolve_all_winmm_hid_imm32_opengl32_and_time_get_time_monotonic`: seluruh 51 simbol teresolusi dan `winmm!timeGetTime` monotonic non-decreasing.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host ws2_32_api crypto_wintrust_api media_stubs_wave3b`
Expected: FAIL (modul belum ada).

- [ ] **Step 3: Implementasikan socket syscalls, `ws2_32_api`, `crypto_wintrust_api`, `media_stubs_wave3b`, dan registrasi di `image_loader.rs`**

- **Pemetaan ordinal `ws2_32.dll` x64 (35 ordinal wajib):** `#1 accept`, `#2 bind`, `#3 closesocket`, `#4 connect`, `#5 getpeername`, `#6 getsockname`, `#7 getsockopt`, `#8 htonl`, `#9 htons`, `#10 ioctlsocket`, `#11 inet_addr`, `#12 inet_ntoa`, `#13 listen`, `#14 ntohl`, `#15 ntohs`, `#16 recv`, `#17 recvfrom`, `#18 select`, `#19 send`, `#20 sendto`, `#21 setsockopt`, `#22 shutdown`, `#23 socket`, `#51 gethostbyaddr`, `#52 gethostbyname`, `#55 getservbyname`, `#56 getservbyport`, `#57 gethostname`, `#103 WSAAsyncSelect`, `#108 WSACancelAsyncRequest`, `#111 WSAGetLastError`, `#112 WSASetLastError`, `#115 WSAStartup`, `#116 WSACleanup`, `#151 __WSAFDIsSet`.
- Pastikan `ws2_32` menyimpan metadata socket `(fd, SocketProtocol, IpKind)` agar `send()`/`WSASend()` mengetahui apakah socket terhubung ke TCP non-loopback untuk gerbang `BLOCK_FIRST_REQ=1`.
- `crypt32.dll`: membaca bundle CA sistem (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`), mengisi `CERT_CONTEXT` nyata untuk `CertOpenSystemStoreW`/`CertEnumCertificatesInStore`/`CertCloseStore`/`CertFreeCertificateContext`/`CertDuplicateCertificateContext`/`CertAddEncodedCertificateToStore`, dan mendelegasikan `CertGetCertificateChain` + `CertVerifyCertificateChainPolicy` ke hook `CryptoVerifier` bila terpasang.
- Perbaiki `SetupDiGetClassDevsA` di `os_builtins_wave3a.rs` agar mengembalikan `INVALID_HANDLE_VALUE` (`u64::MAX`) seperti `SetupDiGetClassDevsW`.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add ws2_32 (53 syms + BLOCK_FIRST_REQ), crypt32 CA store, wintrust opt-in, and media stubs"
```

---

### Task 3: `wayland-runner` — Hook `GlibcDnsResolver`, `OpenSslCryptoVerifier`, & Builtin `winhttp.dll` (Sync + `WINHTTP_FLAG_ASYNC` via `libssl.so.3`/`.4`)

**Files:**
- Create: `crates/wayland-runner/src/net_crypto_hooks.rs`
- Create: `crates/wayland-runner/src/winhttp_api.rs`
- Modify: `crates/wayland-runner/src/main.rs` (deklarasi modul + injeksi hook DNS/Crypto + registrasi `winhttp.dll`)

**Interfaces:**
- Consumes: Task 2 (`DnsResolver`, `CryptoVerifier`, `load_system_ca_der_certs`), `DynamicLibrary` (`ffi.rs`), `PosixThreadSpawner` / `ThreadContext`
- Produces:
  - `wayland_runner::net_crypto_hooks::{GLIBC_DNS_RESOLVER, OPENSSL_CRYPTO_VERIFIER}`
  - `wayland_runner::winhttp_api::{BUILTIN_WINHTTP_HANDLE, resolve_winhttp_symbol}` (seluruh 20 simbol `winhttp.dll` termasuk `WinHttpSetStatusCallback` & `WINHTTP_FLAG_ASYNC`)

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk DNS, `CryptoVerifier`, dan `winhttp.dll` (sync + async)**

- `net_crypto_hooks.rs`:
  - `glibc_dns_resolver_resolves_localhost_ipv4_and_openssl_crypto_loads_safely`: resolve `"localhost"` → `127.0.0.1` / `::1`, serta uji `OPENSSL_CRYPTO_VERIFIER` menolak DER rusak tanpa panic.
- `winhttp_api.rs`:
  - `winhttp_resolves_all_twenty_symbols_and_handles_sync_and_async_local_http`: jalankan `std::net::TcpListener` lokal yang mengembalikan `HTTP/1.1 200 OK` dengan `Transfer-Encoding: chunked` body `"hello-winhttp"`; uji alur `WinHttpOpen` → `WinHttpConnect` → `WinHttpOpenRequest` → `WinHttpSendRequest` → `WinHttpReceiveResponse` → `WinHttpQueryDataAvailable` → `WinHttpReadData` → `WinHttpCloseHandle` baik **sinkron** maupun **`WINHTTP_FLAG_ASYNC`** (memverifikasi `WINHTTP_STATUS_CALLBACK` menerima status `SENDREQUEST_COMPLETE` & `HEADERS_AVAILABLE` & `DATA_AVAILABLE`!). Verifikasi juga `libssl.so.3` (fallback `libssl.so.4`) ter-`dlopen` residen di `OnceLock`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner net_crypto_hooks winhttp_api`
Expected: FAIL (modul belum ada).

- [ ] **Step 3: Implementasikan `net_crypto_hooks.rs` dan `winhttp_api.rs`**

- `GlibcDnsResolver`: panggil `getaddrinfo`/`freeaddrinfo`/`getnameinfo` milik glibc dengan struct ABI `#[repr(C)] AddrInfoLayout` (`48` byte, `const` asserts).
- `OpenSslCryptoVerifier`: `dlopen("libcrypto.so.3")` (fallback `"libcrypto.so.4"` / `"libcrypto.so"`), residen di `OnceLock` (`Box::leak`), memvalidasi rantai DER X.509 terhadap DER root CA dari `load_system_ca_der_certs()`.
- `winhttp_api.rs`:
  - `dlopen("libssl.so.3")` (fallback `"libssl.so.4"` / `"libssl.so"`), residen di `OnceLock`, `SSL_CTX_set_default_verify_paths` + fallback path CA distro.
  - Mendukung HTTP/1.1 (`GET`/`POST`/`HEAD`), `Content-Length`, `Transfer-Encoding: chunked`, redirect `301`/`302`/`303`/`307`/`308` (maks 5 hop), `WinHttpAddRequestHeaders`, `WinHttpQueryHeaders` (status code, raw headers), `WinHttpGetIEProxyConfigForCurrentUser` / `WinHttpGetDefaultProxyConfiguration` / `WinHttpGetProxyForUrl` (no-proxy bersih).
  - Mode `WINHTTP_FLAG_ASYNC` (`0x1000_0000`): menjadwalkan request di `std::thread` yang terlebih dahulu mengalokasikan & memasang `ThreadContext` (`GS`) sementara selama mengeksekusi callback guest `WINHTTP_STATUS_CALLBACK` (`extern "win64"`), lalu melepas `GS` dengan bersih saat selesai.

- [ ] **Step 4: Verifikasi unit test `wayland-runner` dan Clippy**

Run:
```bash
cargo test -p wayland-runner net_crypto_hooks winhttp_api && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/wayland-runner/
git commit -m "feat(wayland-runner): add glibc DNS, OpenSSL CryptoVerifier, and sync/async winhttp.dll"
```

---

### Task 4: `wayland-runner` — Audio `PipeWire` (`libpipewire-0.3.so.0` + SPSC Ring Buffer) & Builtin `ole32.dll` / `oleaut32.dll` (COM + WASAPI)

**Files:**
- Create: `crates/wayland-runner/src/pipewire_audio.rs`
- Create: `crates/wayland-runner/src/ole_com_api.rs`
- Modify: `crates/wayland-runner/src/main.rs` (daftarkan `ole32.dll` & `oleaut32.dll`)

**Interfaces:**
- Consumes: Task 1 (`SymbolRegistry::wave_three_b()`), `DynamicLibrary` (`ffi.rs`), `linux_host::win64_api::{win64_heap_alloc, win64_heap_free}`
- Produces:
  - `wayland_runner::pipewire_audio::{SpscAudioRing, PipeWireSink, AudioBackendMode}` (mode `PipeWire` atau fallback `SilentTimer` bila daemon tidak tersedia)
  - `wayland_runner::ole_com_api::{BUILTIN_OLE32_HANDLE, BUILTIN_OLEAUT32_HANDLE, resolve_ole32_symbol, resolve_oleaut32_symbol}` (`ole32` 14 simbol + `oleaut32` 9 ordinal + vtable COM Win64 `IMMDeviceEnumerator` → `IMMDevice` → `IAudioClient` → `IAudioRenderClient`)

- [ ] **Step 1: Verifikasi offset struct PipeWire/SPA dengan `cc` (header `/usr/include/pipewire-0.3/` & `/usr/include/spa-0.2/`) lalu tulis unit test RED**

- `pipewire_audio.rs`:
  - `spsc_audio_ring_wraps_cleanly_without_losing_samples`: push/pop across wrap-around boundary, overflow clamp, empty read zero-fill.
  - `pipewire_sink_opens_or_falls_back_to_silent_timer_cleanly`: start sink stereo 48 kHz `f32`, tulis 2048 frame sinus, periksa `padding_frames()` turun atau tetap terkelola, lalu stop bersih tanpa panic baik saat PipeWire aktif maupun headless.
- `ole_com_api.rs`:
  - `ole_com_resolves_all_symbols_ordinals_and_wasapi_vtable_lifecycle`: seluruh 14 `ole32` + 9 ordinal `oleaut32` (`#2, #4, #6, #7, #8, #9, #12, #23, #24`) teresolusi; `CoInitializeEx` → `CoCreateInstance(CLSID_MMDeviceEnumerator)` → `GetDefaultAudioEndpoint` → `Activate(IID_IAudioClient)` → `GetMixFormat` → `Initialize` → `GetBufferSize` → `GetService(IID_IAudioRenderClient)` → `GetBuffer` → `ReleaseBuffer` → `Start` → `Stop` → `Release` berjalan lengkap; serta `CoTaskMemFree` membebaskan buffer dari `CoTaskMemAlloc` maupun `win64_heap_alloc(PROCESS_HEAP_HANDLE, ...)`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner pipewire_audio ole_com_api`
Expected: FAIL (modul belum ada).

- [ ] **Step 3: Implementasikan `pipewire_audio.rs` dan `ole_com_api.rs`**

- `SpscAudioRing`: lock-free single-producer single-consumer berbasis `AtomicUsize` (`Acquire`/`Release`) sehingga callback `process` thread RT PipeWire tidak pernah menyentuh mutex.
- `PipeWireSink`: `dlopen("libpipewire-0.3.so.0")` residen di `OnceLock`, `pw_init` → `pw_thread_loop_new` → `pw_stream_new_simple` → `pw_stream_connect` (`PW_DIRECTION_OUTPUT`, `SPA_AUDIO_FORMAT_F32`, 48000 Hz, 2 channel). Jika `dlopen` atau koneksi daemon gagal, jatuh ke `AudioBackendMode::SilentTimer` yang memajukan konsumsi sampel berdasarkan `Instant::now()`.
- `ole32.dll` (14 simbol) + `oleaut32.dll` (9 ordinal standar Win64: `#2 SysAllocString`, `#4 SysAllocStringLen`, `#6 SysFreeString`, `#7 SysStringLen`, `#8 VariantInit`, `#9 VariantClear`, `#12 VariantCopy`, `#23 SafeArrayCreate` / alias valid sesuai export x64 `oleaut32.dll`, `#24 SafeArrayDestroy` — verifikasi nomor ordinal x64 terhadap dokumentasi Wine/Win64 saat implementasi!).
- Vtable COM Win64 fixed-width (`#[repr(C)]`) lengkap untuk `IUnknown`, `IMMDeviceEnumerator`, `IMMDevice`, `IAudioClient`, `IAudioRenderClient` (`QueryInterface`, `AddRef`, `Release` refcounted aman).

- [ ] **Step 4: Verifikasi unit test `wayland-runner` dan Clippy**

Run:
```bash
cargo test -p wayland-runner pipewire_audio ole_com_api && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/wayland-runner/
git commit -m "feat(wayland-runner): add PipeWire SPSC audio sink and ole32/oleaut32 COM WASAPI bridge"
```

---

### Task 5: `wayland-runner` — `wl_seat` (`wl_keyboard`/`wl_pointer` v≤5) → Win32 Message Loop (`user32.dll` +111 & `gdi32.dll` +12)

**Files:**
- Modify: `crates/wayland-runner/src/wayland_protocol.rs` (tabel `wl_interface` / listener `wl_seat`, `wl_keyboard`, `wl_pointer` tepat sesuai `/usr/share/wayland/wayland.xml` versi ≤ 5)
- Modify: `crates/wayland-runner/src/wayland_client.rs` (bind `wl_seat` ≤ v5, antrean `WaylandInputEvent`, `poll` fd non-blocking/timeout)
- Modify: `crates/wayland-runner/src/user32_api.rs` (+111 simbol Wave 3B termasuk message loop penuh, `wl_seat` pump, `CallWindowProcW`, `GetAsyncKeyState`, `GetKeyState`, `GetRawInput*`, `SetWindowLongPtr*`/`GetWindowLongPtr*`, `ShowWindow`, stub dialog/clipboard/hook dingin)
- Modify: `crates/wayland-runner/src/gdi32_api.rs` (+12 simbol Wave 3B)

**Interfaces:**
- Consumes: Task 1 (`MsgLayout`, `MessageQueue`, `KeyStateTable`, `WM_*`, `VK_*`, `PM_*`, `SymbolRegistry::wave_three_b()`), `WaylandConnection`
- Produces:
  - `wayland_client::WaylandInputEvent` (`Key { key, pressed, time_ms }`, `PointerMotion { x, y, time_ms }`, `PointerButton { button, pressed, time_ms }`, `PointerAxis { vertical_delta, time_ms }`, `FocusLost`)
  - `user32_api::resolve_user32_symbol` (136 simbol: 25 Wave 2B + 111 Wave 3B)
  - `gdi32_api::resolve_gdi32_symbol` (33 simbol: 21 Wave 2B + 12 Wave 3B)

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu untuk `wl_seat` ABI, `user32`/`gdi32` coverage, dan reentransi `DispatchMessageW`**

- `wayland_protocol.rs`: `wayland_protocol_seat_keyboard_pointer_listener_sizes_match_v5_abi` (`size_of` asserts + verifikasi versi bind `min(advertised, 5)`).
- `user32_api.rs`:
  - `user32_and_gdi32_resolve_every_wave_three_b_symbol`: seluruh 136 `user32.dll` dan 33 `gdi32.dll` teresolusi non-nol.
  - `user32_dispatch_message_invokes_wndproc_without_holding_lock_allowing_reentrant_get_window_long`: daftarkan kelas dengan `WndProc` yang di dalamnya memanggil `GetWindowLongPtrW(hwnd, GWLP_USERDATA)` dan `PostQuitMessage(7)`; kirim `WM_USER + 1` via `SendMessageW` dan uji `PeekMessageW(..., PM_REMOVE)` + `DispatchMessageW` → tidak deadlock dan mengembalikan `WM_QUIT` `wParam == 7`!

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p wayland-runner user32_api gdi32_api wayland_protocol`
Expected: FAIL (simbol & event `wl_seat` baru belum ada).

- [ ] **Step 3: Implementasikan `wl_seat` v≤5, `user32_api.rs` (+111), dan `gdi32_api.rs` (+12)**

- Di `wayland_client.rs`: bind `wl_seat` dengan `version.min(5)` agar seluruh field listener (`wl_keyboard` s.d. `repeat_info`, `wl_pointer` s.d. `axis_source`/`axis_stop`/`axis_discrete`) pasti terisi lengkap; konversi `wl_fixed_t` (`val / 256.0`) untuk koordinat/wheel; tambahkan `wl_display_get_fd` + `pump_events(timeout_ms: i32)`.
- Di `user32_api.rs`: pastikan `DispatchMessageA/W`, `SendMessageA/W`, `SendMessageTimeoutA/W`, dan `CallWindowProcW` selalu membaca pointer `wnd_proc` di bawah mutex singkat lalu **melepas mutex sebelum memanggil `wnd_proc` guest**. Pemetaan evdev scancode → `VK_*` dasar (A–Z, 0–9, WASD, Arrow, Space, Enter, Esc, Shift, Ctrl, Alt, Tab, Backspace, F1–F12) memperbarui `KeyStateTable` (`GetAsyncKeyState`/`GetKeyState`).
- Simbol dialog/clipboard/hook dingin (`DialogBoxParamW`, `OpenClipboard`, `SetWindowsHookExW`, dll.) memakai `define_traced_stub!`.
- Di `gdi32_api.rs`: implementasikan `GetDeviceCaps` (resolusi layar dari `wl_output`/default 1920×1080, 32 bpp, 60 Hz), `ChoosePixelFormat`/`SetPixelFormat`/`SwapBuffers` minimal + `DeleteObject`/`SelectObject` aman, dan `define_traced_stub!` untuk font/DIB dingin.

- [ ] **Step 4: Verifikasi unit test `wayland-runner` dan Clippy**

Run:
```bash
cargo test -p wayland-runner && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 5**

```bash
git add crates/wayland-runner/
git commit -m "feat(wayland-runner): wire wl_seat keyboard/pointer v<=5 to Win32 message loop, user32 (+111), and gdi32 (+12)"
```

---

### Task 6: Registrasi CLI/Inspect Wave 3B, Fixture PE64 Freestanding Wave 3B, & Verifikasi Akhir (4 Biner Inti HSR + `AkSoundEngine.dll` = `0 missing` OS)

**Files:**
- Modify: `crates/wayland-runner/src/main.rs` (`inspect` memakai `SymbolRegistry::wave_three_b()`, injeksikan `GLIBC_DNS_RESOLVER` & `OPENSSL_CRYPTO_VERIFIER`, daftarkan `ole32`/`oleaut32`/`winhttp`)
- Modify: `crates/executable-runner/src/main.rs` (`inspect` memakai `SymbolRegistry::wave_three_b()`)
- Create: `fixtures/windows-m3/wave3b_net_win_audio_test.c` + file `.def` (`ws2_32_m3.def`, `crypt32_m3.def`, `wintrust_m3.def`, `ole32_m3.def`, `winmm_m3.def`, `user32_m3.def`, `winhttp_m3.def`)
- Modify: `fixtures/windows-m3/build_m3_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs`
- Create: `docs/superpowers/reports/2026-12-29-milestone3-wave3b-report.md`

**Interfaces:**
- Consumes: Task 1–5 (`SymbolRegistry::wave_three_b`, `ws2_32`, `crypt32`, `wintrust`, `winhttp`, `user32`, `gdi32`, `ole32`, `oleaut32`, `winmm`, `hid`, `imm32`, `opengl32`, `GLIBC_DNS_RESOLVER`, `OPENSSL_CRYPTO_VERIFIER`)
- Produces:
  - Fixture PE64 `wave3b_net_win_audio_test.exe` memverifikasi end-to-end:
    - `BLOCK_FIRST_REQ=1` (TCP loopback `127.0.0.1` lolos tanpa mengonsumsi gate; TCP non-loopback `192.0.2.1:443` ditolak pertama dengan `10061` `WSAECONNREFUSED`).
    - `STUB_WINTRUST=1` (`CryptCATAdminEnumCatalogFromHash` → `1`, `CryptCATCatalogInfoFromContext` → `1`, `CryptCATAdminReleaseCatalogContext` → `1`).
    - `ws2_32` ordinal `#115` (`WSAStartup`), `#116` (`WSACleanup`), `#16` (`recv`), `#19` (`send`), `getaddrinfo("localhost")`.
    - `crypt32` `CertOpenSystemStoreW(L"ROOT")` mengembalikan > 0 CA sertifikat.
    - `ole32` WASAPI `IMMDeviceEnumerator` → `IAudioClient` → `IAudioRenderClient` (tulis frame sinus F32 & stop bersih) + `CoTaskMemFree` atas pointer `SHGetKnownFolderPath`.
    - `user32` `RegisterClassExW` → `CreateWindowExW` → `PeekMessageW`/`DispatchMessageW` → `WndProc` reentrant (`GetWindowLongPtrW` + `PostQuitMessage`).
    - `winmm` `timeGetTime()` monotonic.

- [ ] **Step 1: Wire `wave_three_b` di kedua runner dan bangun fixture PE64 freestanding Wave 3B**

- Perbarui `crates/wayland-runner/src/main.rs` & `crates/executable-runner/src/main.rs`.
- Tambahkan `.def` dan `wave3b_net_win_audio_test.c`, bangun via `fixtures/windows-m3/build_m3_fixtures.sh`.

- [ ] **Step 2: Tambahkan integration test E2E di `crates/executable-runner/tests/end_to_end.rs`**

- `wave_three_b_net_wintrust_msgloop_and_wasapi_fixture_passes_e2e`: menjalankan `win64-wayland-runner run --block-first-net-req --stub-wintrust` pada `wave3b_net_win_audio_test.exe` (exit code `0`, output `"PASS: wave3b-complete"`).
- `wave_three_b_wintrust_disabled_rejects_catalog_stub`: menjalankan dengan flag `--stub-wintrust` dimatikan dan memastikan `CryptCATAdminEnumCatalogFromHash` mengembalikan `0`.

- [ ] **Step 3: Verifikasi lengkap seluruh gerbang mutu Wave 3B & audit read-only HSR**

Run:
```bash
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo build --release --workspace && \
for f in StarRail.exe UnityPlayer.dll GameAssembly.dll mhypbase.dll StarRail_Data/Plugins/x86_64/AkSoundEngine.dll StarRail_Data/Plugins/x86_64/HYPass.dll StarRail_Data/Plugins/x86_64/AccountPlatNative.dll StarRail_Data/Plugins/x86_64/HoYoNetworkSDK.dll StarRail_Data/Plugins/x86_64/HoYoSDKNetworkFallback.dll; do
  echo "=== $f ==="
  ./target/release/win64-wayland-runner inspect "/mnt/SSD_Data/GAME/HSR/$f" | grep -E "MISSING|Summary"
done
```
Expected:
- `StarRail.exe`: **`0 missing` OS** (sisa hanya `UnityPlayer.dll!UnityMain`).
- `UnityPlayer.dll`: **`0 missing` OS**.
- `GameAssembly.dll`: **`0 missing` OS**.
- `mhypbase.dll`: **`0 missing` OS** (sisa hanya `dxgi.dll!CreateDXGIFactory`).
- `AkSoundEngine.dll`: **`0 missing` OS**.
- `HYPass.dll` / `AccountPlatNative.dll` / `HoYoNetworkSDK.dll` / `HoYoSDKNetworkFallback.dll`: **`0 missing` di seluruh DLL Wave 3A+3B (`ws2_32`, `crypt32`, `winhttp`, `ole32`, `user32`, `wintrust`)**.
- Audit statis `AGENTS.md`: 0 `#[allow]`, 0 `.unwrap()`/`.expect()`, 0 `dolphin`/`shadow` di luar baris 1 & test negatif, 0 `libc`/`std`/`wayland`/`vulkan`/`pipewire`/`ssl`/`crypto` di 4 crate inti, `readelf -d target/release/win64-runner` tetap statis murni.
- Simpan laporan ke `docs/superpowers/reports/2026-12-29-milestone3-wave3b-report.md`.

- [ ] **Step 4: Commit Task 6**

```bash
git add crates/ fixtures/windows-m3/ docs/superpowers/plans/2026-12-29-milestone3-wave3b-network-tls-input-audio.md docs/superpowers/reports/2026-12-29-milestone3-wave3b-report.md
git commit -m "feat(m3-wave3b): complete net/TLS, wintrust, wl_seat message loop, PipeWire WASAPI, and HSR OS audit"
```
