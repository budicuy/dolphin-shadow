<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Laporan Milestone 3 — Wave 3B (Jaringan, TLS, Wintrust, Input `wl_seat`, & Audio PipeWire/WASAPI)

## Ringkasan Eksekusi
Seluruh 6 task Wave 3B selesai dan terverifikasi pada branch `main` (dari `760ef2e`):
1. **Task 1 (`b076f1f`) — `windows-runtime`:** Tipe `MsgLayout` (48B), `PointLayout` (8B), `MessageQueue`, `KeyStateTable`, `FirstRequestGate` (2A: hanya TCP non-loopback `SOCK_STREAM`), parser `cert_pem`, serta `SymbolRegistry::wave_three_b()` (**861 simbol bernama + 60 ordinal**).
2. **Task 2 (`b921b33`) — `linux-host`:** 13 raw Linux socket syscalls + `PollFdLayout` (8B), `ws2_32.dll` (**53 simbol termasuk 35 ordinal** + `DnsResolver` + `BLOCK_FIRST_REQ=1`), `crypt32.dll` (**24 simbol** + CA store sistem + `CryptoVerifier`), `wintrust.dll` (**9 simbol** + `STUB_WINTRUST=1`), stub media (`winmm` 23, `hid` 14, `imm32` 8, `opengl32` 6), perbaikan `SetupDiGetClassDevsA` → `INVALID_HANDLE_VALUE`, serta ekspor publik `win64_heap_alloc`/`win64_heap_free`.
3. **Task 3 (`6527703`) — `wayland-runner` DNS/TLS/`winhttp`:** `GlibcDnsResolver` (`getaddrinfo`), `OpenSslCryptoVerifier` (`dlopen("libcrypto.so.3"/".4")`), serta builtin `winhttp.dll` (**20 simbol**, HTTP/1.1 + HTTPS via `libssl.so.3`/`.4`, chunked, redirect maks 5 hop, sinkron + `WINHTTP_FLAG_ASYNC`).
4. **Task 4 (`69f82f9`) — `wayland-runner` PipeWire + COM/WASAPI:** `SpscAudioRing` lock-free (`AtomicU32` + `AtomicUsize`), `PipeWireSink` (`libpipewire-0.3.so.0` dengan offset ABI terverifikasi `cc` + fallback `SilentTimer`), `ole32.dll` (**14 simbol** + vtable COM `IMMDeviceEnumerator` → `IMMDevice` → `IAudioClient` → `IAudioRenderClient` + `CoTaskMemAlloc`/`CoTaskMemFree`), dan `oleaut32.dll` (**9 ordinal** Win64 standar).
5. **Task 5 (`81bbce9`) — `wayland-runner` `wl_seat` v≤5 & UI:** Bind `wl_seat`/`wl_pointer`/`wl_keyboard` di versi `min(advertised, 5)` sesuai `wayland.xml`, `poll(wl_display_get_fd)` + antrean `WaylandInputEvent`, perluasan `user32.dll` (**136 simbol**: 25 Wave 2B + 111 Wave 3B, pelepasan mutex sebelum `WndProc`), dan `gdi32.dll` (**33 simbol**: 21 Wave 2B + 12 Wave 3B).
6. **Task 6 — Fixture E2E & Audit HSR:** Registrasi `SymbolRegistry::wave_three_b()` di kedua runner, perbaikan `ws2_getaddrinfo` (preferensi IPv4 + dukungan IPv6 28B) dan implementasi `CertContextLayout`/`CertEnumCertificatesInStore`/`CertFreeCertificateContext`/`CertDuplicateCertificateContext`/`CertGetCertificateChain`/`CertVerifyCertificateChainPolicy`, serta fixture freestanding `fixtures/windows-m3/wave3b_net_win_audio_test.exe` (8.0K).

## Hasil Pengujian & Audit
- **Unit & E2E Workspace (`cargo test --workspace`):** **208/208 PASS** (`executable-runner` E2E 23, `linux-host` 79, `portable-executable` 21, `wayland-runner` 29, `windows-runtime` 56).
- **Miri (`cargo +nightly miri test -p portable-executable -p windows-runtime`):** **77/77 PASS** (full run pra-fix-pass) + **5/5 PASS** re-check `windows-runtime` (`net_types`/`window_types`).
- **Clippy (`cargo clippy --workspace --all-targets -- -D warnings`):** **0 warning**.
- **Final Review (`pro`, `760ef2e..b83c1a3`):** Seluruh **5 temuan Critical** dan **6 temuan Important** diperbaiki dalam satu fix pass (UAF `crypt32` dengan `Arc<[u8]>` + `MinimalCertChainContext`, `IAudioRenderClient::GetBuffer` prealloc + `in_flight`, TLS `SSL_set1_host` + tolak silent `SSL_VERIFY_NONE` + port `0` → `443` + `WinHttpAsyncResultLayout` 16B + `Condvar` + `closed`, `oleaut32!#12` `VariantChangeType` + IID validation, `ws2_32` accepted-loopback `peer_ip` + `WSAENOTSOCK` + `sendto` gate + translasi `AF_INET6`/`SO_*` + ordinal `#103`, `winhttp` redirect header strip & `QueryHeaders`, `SpscAudioRing` indeks monotonik `AtomicU64`, `user32` blocking `GetMessageW`/`WNDCLASSW`/focus cleanup, `wayland_client` `POLLERR`/`POLLHUP`).
- **Fixture Wave 3B:**
  - `wave_three_b_net_wintrust_msgloop_and_wasapi_fixture_passes_e2e`: **PASS** (`NET_GATE_BLOCKED=1`, `PASS: wave3b-complete`, exit `0`).
  - `wave_three_b_wintrust_disabled_rejects_catalog_stub`: **PASS** (`WINTRUST_DISABLED`, exit `30`).
- **Ukuran Binary & Statik:**
  - `target/release/win64-runner`: **`911K`**, tanpa dynamic section (`readelf -d`).
  - `target/release/win64-wayland-runner`: **`2.1M`**.
- **Audit Statis `AGENTS.md`:** 0 `#[allow]`, 0 `#![allow]`, 0 `.unwrap()`/`.expect()` pada 4 crate inti, 0 kebocoran `dolphin`/`shadow` di luar header baris 1 dan test negatif, 0 dependensi `libc`/`libwayland`/`libvulkan`/`libpipewire`/`libssl`/`libcrypto` pada 4 crate inti.

## Hasil Audit Read-Only HSR (`win64-wayland-runner inspect`)
| Biner | Status | Sisa Impor |
|---|---|---|
| `StarRail.exe` | **73 ready, 1 missing** | Hanya `UnityPlayer.dll!UnityMain` (**0 missing OS**) |
| `UnityPlayer.dll` | **602 ready, 0 missing** | **0 missing OS** |
| `GameAssembly.dll` | **320 ready, 0 missing** | **0 missing OS** |
| `mhypbase.dll` | **448 ready, 1 missing** | Hanya `dxgi.dll!CreateDXGIFactory` (**0 missing OS**) |
| `AkSoundEngine.dll` | 112 ready, 2 missing | 2 sisa Wave 3A (`SetThreadAffinityMask`, `SetupDiGetDeviceInstanceIdW`), **0 missing Wave 3B** |
| `HYPass.dll` | 237 ready, 21 missing | **0 missing Wave 3B** (sisa `bcrypt`/`ADVAPI32` CryptoAPI/`KERNEL32` IOCP) |
| `AccountPlatNative.dll` | 258 ready, 35 missing | **0 missing Wave 3B** (sisa `ADVAPI32`/`WLDAP32`/`KERNEL32`/`dxgi`/`d3d11`) |
| `HoYoNetworkSDK.dll` | 156 ready, 11 missing | **0 missing Wave 3B** (sisa `CryptImportKey`/`WLDAP32`) |
| `HoYoSDKNetworkFallback.dll` | 202 ready, 19 missing | **0 missing Wave 3B** (sisa `ADVAPI32`/`MoveFileExA`/`WLDAP32`) |

## Catatan Menuju Wave 3C
- Tambahkan `xinput1_4.dll` (alias `xinput1_3.dll`/`xinput9_1_0.dll`) via `evdev`/`hidraw`.
- Tambahkan protokol Wayland `relative-pointer-unstable-v1` + `pointer-constraints-unstable-v1` untuk kamera 3D.
- Lengkapi 2 simbol tersisa pada `AkSoundEngine.dll` (`SetThreadAffinityMask`, `SetupDiGetDeviceInstanceIdW`) saat uji boot live `StarRail.exe` bersama DXVK v3.2.1.
