<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Spesifikasi Desain — Restrukturisasi Modular Multi-Game, Eliminasi God Files & Nama Historis `wave*`, dan Pembaruan `AGENTS.md`

- **Tanggal:** 2026-12-30
- **Status:** Disetujui Pemilik Proyek (Telah Melewati Builder Check)
- **Baseline:** `main` @ `a757653` (Milestone 5 resmi selesai: 518 test PASS, Clippy 0 warning, Miri 0 UB, `win64-runner` 100% statis, live `StarRail.exe` playable di Wayland)
- **Cakupan Workspace:** 5 crate di `crates/` + [AGENTS.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/AGENTS.md) + `scripts/gen_vulkan_thunks.py`

---

## 1. Tujuan, Latar Belakang, & Pernyataan Orisinalitas (Intent & Why)

Seluruh arsitektur runtime Windows x64 di repositori ini dirancang ulang dari nol dan dibangun 100% murni secara *clean-room* di Rust tanpa komponen, daemon broker terpusat, ataupun tambalan dari lapisan kompatibilitas eksternal mana pun.

Dengan selesainya Milestone 5 (satu game modern lengkap sudah berjalan playable di Wayland beserta DX11/DXVK, Chromium/CEF multi-process, DirectWrite/TrueType, PipeWire audio, dan Zero-IPC Unified Input Fabric), fokus berikutnya adalah **mempersiapkan basis kode untuk mendukung berbagai macam game Windows lain** (Unreal Engine, Unity lain, engine klasik/DirectInput, game multi-process/launcher, dsb.).

Audit atas basis kode saat ini (`117.356` baris, `114` file `.rs` di 5 crate) menunjukkan 3 hambatan struktural utama:
1. **Struktur datar (*flat sprawl*):** `0` sub-folder di dalam `src/` pada kelima crate (`linux-host` 41 file datar / `62.780` baris, `wayland-runner` 25 file datar / `34.462` baris, `windows-runtime` 32 file datar / `15.408` baris).
2. ***God files* berat:** `17` file melebihi `2.000` baris (puncak: `user32_api.rs` `7.860`, `win64_api.rs` `7.499`, `kernel32_wave3a.rs` `5.166`, `wayland_client.rs` `4.532`, `cef_os_wave5b.rs` `4.098`, `ws2_32_api.rs` `3.548`, `iocp_threadpool_api.rs` `3.306`, `dwrite_com.rs` `3.032`).
3. **Penamaan historis `wave*` yang memecah satu DLL ke banyak file:** Satu DLL seperti `kernel32.dll`, `user32.dll`, `advapi32.dll`, `crypt32.dll`, atau `gdi32.dll` tersebar di 3–5 file `*_wave3a/3b/4c/5a/5b/5c.rs`, sehingga membingungkan saat menambah fungsi atau DLL baru untuk game baru.

Restrukturisasi ini bertujuan menata ulang seluruh repositori secara **100% *behavior-preserving* (aman tanpa regresi)** agar setiap subsistem & DLL punya satu rumah kanonik yang jelas, tidak ada lagi *god files* maupun nama `wave*`, dan seluruh aturan tersebut dikunci permanen di `AGENTS.md`.

---

## 2. Target (Goals), Non-Goals, & Anti-Goals

### Goals
1. **Eliminasi total nama historis `wave*` & milestone di seluruh pengidentifikasi `crates/`:**
   - Nol nama folder, file `.rs`, modul, enum/struct/varian (`SymbolId::Wave*`), konstanta (`WAVE_*`, `MILESTONE_ZERO_SYMBOLS`), konstruktor (`SymbolRegistry::wave_*`), fungsi resolver (`resolve_*_wave*`), maupun nama unit/E2E test (termasuk 3 nama test yang masih memuat judul game seperti `starrail`/`zfgamebrowser`) yang memakai label historis `wave*`/`m1..m9` atau judul game tertentu.
   - **Pengecualian eksplisit:** (a) Istilah resmi API audio Win32 (`WaveFormatExtensibleLayout`, `default_wave_format`, `waveOut*`, `waveIn*`) **wajib dipertahankan** karena merupakan nama ABI Windows yang sah; (b) nama teknologi generik (`cef`, `dxvk`, `wayland`, `vulkan`, `pipewire`, `xinput`, `dinput8`, `hid`, `wasapi`, `ntsync`) bukan judul game sehingga tetap sah; (c) string literal path menuju `fixtures/windows-m1..m5/...` atau direktori uji disk lokal (`/mnt/SSD_Data/GAME/...` yang dijaga `if !exists() { return; }`) tidak diubah agar biner fixture E2E tetap utuh.
2. **Pohon sub-folder berbasis domain & DLL kanonik pada 5 crate yang ada (1 rumah kanonik per DLL):**
   - **Satu DLL tidak boleh tersebar lintas folder:** setiap DLL memiliki tepat satu rumah kanonik dan satu fungsi resolver publik (`resolve_<dll>_symbol`).
   - DLL utama/kaya (> ~300 baris implementasi nyata) masing-masing menempati folder sendiri `win32/<dll>/` (`kernel32/`, `ntdll/`, `advapi32/`, `ws2_32/`, `dwrite/`, `user32/`, `gdi32/`, `winhttp/`, `dinput8/`); keluarga DLL yang erat terkait menempati 1 folder domain (`win32/msvcrt/`, `win32/crypt32/`, `win32/shell/`, `win32/ole/`, `win32/input_api/`); DLL tipis/stub kecil (< ~200–300 baris) dikelompokkan di `win32/misc/` (dan dipromosikan ke folder `win32/<dll>/` sendiri bila nanti berkembang); `vulkan-1.dll` tetap berada di `backend/vulkan/` karena langsung menjembatani `libvulkan.so.1` dan trampoline generator, dengan pendaftaran terpusat lewat `win32/mod.rs`.
   - Pemisahan terstruktur antara lapisan host Linux/Wayland (`platform/`, `runtime/`, `ipc/`, `backend/`) dan lapisan proyeksi ABI Windows (`win32/`).
3. **Pemecahan seluruh *god files* dengan batas ukuran terukur:**
   - **Soft target:** `<= 600` baris per file `.rs`.
   - **Hard cap produksi:** `<= 1.000` baris kode produksi non-test per file `.rs`.
   - **Hard cap total file:** `<= 1.200` baris per file `.rs` (termasuk `#[cfg(test)]`). Jika unit test suatu modul membuat file melewati batas, test dipisah ke `tests.rs` (atau folder `tests/` di dalam modul tersebut, di-include via `#[cfg(test)] mod tests;`).
   - **Pengecualian resmi terbatas:** Hanya file hasil generator mesin (`crates/wayland-runner/src/backend/vulkan/thunks.rs` dari `scripts/gen_vulkan_thunks.py`), yang wajib mencantumkan penanda `//! @generated by scripts/...` pada baris ke-2.
4. **Titik ekstensi tunggal untuk ekspansi multi-game:**
   - Seluruh slot konstanta `BUILTIN_*_HANDLE` (`0x01..0x3F`, termasuk 7 handle eksklusif `wayland-runner`: `USER32`, `GDI32`, `VULKAN1`, `OLE32`, `OLEAUT32`, `WINHTTP`, `XINPUT`) dipusatkan pada satu tabel tunggal `linux_host::win32::handles` dengan unit test keunikan (nol bentrok lintas crate). Slot `0x32` dicadangkan dengan pengecualian eksplisit untuk `dwrite.dll` yang memakai `dwrite_module_handle()` (alamat biner PE64 valid `DWRITE_PE_STUB` 4 KiB untuk pemeriksaan `PEImage::VerifyMagic` Chromium — **dilarang** diganti handle sintetis `0xFFFF_...`).
   - Registrasi DLL inti dipusatkan di `linux_host::win32::register_core_builtins(...)` dan registrasi DLL grafis/input/audio/COM dipusatkan di `wayland_runner::win32::graphics_builtins()`.
   - Menambah DLL baru bagi game baru cukup: alokasikan 1 slot `BUILTIN_*_HANDLE` di `linux_host::win32::handles`, buat modul di `win32/<dll>/` (atau `win32/misc/` bila stub tipis), daftarkan 1 baris di `win32/mod.rs`, dan tambahkan entri katalog simbol di `windows-runtime/src/symbols/`.
5. **Pembaruan permanen `AGENTS.md`:**
   - Menambahkan bagian baru **`## 10. Arsitektur Direktori, Penamaan Berbasis Domain/DLL, & Batas Ukuran File`** agar agen maupun kontributor manusia selalu mematuhi pohon folder, batas ukuran file, larangan penamaan historis/spesifik-game, dan alur standar penambahan DLL/subsistem multi-game.
6. **Jaminan 100% *behavior-preserving*:**
   - Nol perubahan logika bisnis/ABI/layout memori. Seluruh `518` test (termasuk 36 E2E), `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +nightly miri test -p portable-executable -p windows-runtime`, `cargo build --release --workspace` (`win64-runner` 100% statis), dan 1 verifikasi smoke live `StarRail.exe` wajib lulus di akhir refactor.

### Non-Goals
- Tidak memecah atau menambah crate baru di `Cargo.toml` (workspace tetap 5 crate: `portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `wayland-runner`).
- Tidak mengubah isi historis `docs/superpowers/{specs,plans,reports}/` maupun nama berkas fixture C/PE biner di `fixtures/windows-hello` dan `fixtures/windows-m1..m5` (karena terikat ke biner kompilasi E2E yang sudah terverifikasi).
- Tidak menambah fitur game baru (DX12, Media Foundation penuh, profil konfigurasi per-game, dll.) atau mengubah algoritma internal yang sudah stabil selama fase restrukturisasi ini.
- Tidak melakukan `git push` ke remote.

### Anti-Goals
- Mencampur bugfix atau perubahan perilaku ke dalam commit restrukturisasi struktural.
- Melanggar kemurnian `#![no_std]` / nol `std` / nol `libc` / nol dependensi baru pada 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`).
- Menambahkan `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, atau melanggar `dead_code = "deny"`.
- Melupakan baris header copyright `// Copyright (c) budicuy by dolphin developer 2026` di baris ke-1 file baru hasil pemecahan.
- Menyisakan modul *shim* re-export sementara bernamakan `*_wave*` setelah fase terkait selesai.
- Mengubah urutan penguncian (`USER32_STATE -> GDI_BITMAP_TABLE -> EVDEV_HUB`) atau melepas proteksi `ACTIVE_RUNTIME_TEST_LOCK`.

---

## 3. Pendekatan yang Dipertimbangkan (Approaches)

| Pendekatan | Mekanisme | Trade-off | Keputusan |
|---|---|---|---|
| **1. Rombak Penuh + Tulis Ulang Tabel Simbol per-DLL dari Nol** | Menata seluruh 5 crate ke sub-folder domain dan menulis ulang total 1.713 entri `SymbolEntry` dari 7 file `wave*_symbols.rs` menjadi tabel baru per-DLL. | Paling bersih secara teoritis, tetapi menimbulkan churn tinggi pada 1.713 entri audit statis M0–M5 dan area Miri-sensitive tanpa manfaat fungsional baru. | Ditolak. |
| **2. Pemecahan *God Files* In-Place Tanpa Menggabung `wave*`** | Memecah ~12 file terbesar di tempat (`win64_api/`, `kernel32_wave3a/`, `cef_os_wave5b/`, `user32_api/`) tanpa menyatukan simbol satu DLL yang tercecer lintas *wave*. | Paling cepat, tetapi gagal menyelesaikan masalah "campur aduk": `kernel32.dll` tetap tersebar di 4 folder berbeda dan nama `wave*` tetap bertahan. | Ditolak. |
| **3. Domain & DLL Kanonik di `linux-host` + `wayland-runner`, Pohon Rapi & Penggantian Nama Domain di `windows-runtime`** | Seluruh file implementasi `*_wave*` di `linux-host` & `wayland-runner` dipensiunkan dan disatukan 1 folder per DLL; semua *god files* dipecah ke `<= 1.000` baris produksi (`<= 1.200` total); di `windows-runtime`, seluruh file ditata ke 5 sub-folder domain, `symbol_registry.rs` dipecah, dan 7 tabel statis dipindahkan ke `symbols/catalog_*.rs` dengan penggantian nama domain (menghapus seluruh nama `wave*` tanpa menulis ulang data 1.713 simbol). | Mendapat arsitektur multi-game 100% bersih tanpa satu pun nama `wave*` dan nol *god file*, sekaligus meminimalkan risiko regresi pada tabel audit statis dan 120 test Miri. | **Dipilih (keputusan user)** |

---

## 4. Konvensi Teknis & Batasan (`AGENTS.md` §1–§10)

1. **Konvensi Direktori Modul Rust 2024:** Gunakan pola `<folder>/mod.rs` secara seragam untuk seluruh direktori subsistem dan DLL (mis. `win32/kernel32/mod.rs`, `backend/wayland/mod.rs`) agar setiap subsistem berdiri mandiri dalam satu folder, tidak menyebar pasangan `<nama>.rs` + `<nama>/` di direktori induk.
2. **Aturan Visibilitas Saat Pemecahan:**
   - State internal suatu DLL (mis. `RuntimeState`, `User32State`, `DevInfoSetTable`) disimpan di `<dll>/state.rs` dengan visibilitas `pub(super)` (atau `pub(crate)` khusus untuk `runtime/state.rs` yang diakses seluruh DLL di `linux-host`).
   - Setiap folder `win32/<dll>/mod.rs` hanya mengekspor `BUILTIN_*_HANDLE`, `resolve_<dll>_symbol`, dan helper lintas-subsistem yang memang diperlukan secara eksplisit (mis. `set_env_value`, `configure_registry_backing_file`, `lookup_wayland_window_ptrs`).
3. **Pemisahan Unit Test:** Modul besar yang memiliki ratusan baris unit test memisahkan test-nya ke `tests.rs` di dalam folder modul yang sama (`#[cfg(test)] mod tests;`) agar file produksi tetap ringkas dan tetap memiliki akses `use super::*;` ke item privat modul.
4. **Ketentuan File Generator (`scripts/gen_vulkan_thunks.py`):**
   - Tambahkan baris `//! @generated by scripts/gen_vulkan_thunks.py` pada baris 2 output generator dan pada `crates/wayland-runner/src/backend/vulkan/thunks.rs`.
   - Tidak ada perubahan logika trampoline Vulkan; file cukup dipindahkan ke `crates/wayland-runner/src/backend/vulkan/thunks.rs` beserta penanda `@generated`.
5. **Kemurnian 4 Crate Inti & Miri:**
   - `portable-executable`, `windows-runtime`, `linux-host`, `executable-runner` wajib tetap `#![no_std]` tanpa `std`, tanpa `libc`, dan tanpa dependensi eksternal baru di luar `smallvec`.
   - Seluruh file `.rs` baru wajib diawali baris ke-1 persis: `// Copyright (c) budicuy by dolphin developer 2026`.
6. **Aturan Ketergantungan Antar-Lapisan (`linux-host`):**
   - `platform/` adalah lapisan host Linux murni (`syscall`, `allocator`, `ntsync_device`, `filesystem`, `crash_handler`, `seh_host`, `trap_thunk`) — **dilarang** bergantung pada `win32/`. (`traced_stub.rs` ditempatkan di `runtime/traced_stub.rs` karena memakai `runtime::state::{set_last_error_code, trace_matches_module}`.)
   - `runtime/` memegang state runtime global (`state.rs`, `traced_stub.rs`, `module_loader/`, `image_loader.rs`, `thread/`, `process_manager.rs`, `process_heap.rs`, `job_object.rs`, `hid_hook.rs`, `sync_primitives/`).
   - `ipc/` berada pada batas jembatan Win32↔Linux: `ipc/namespace.rs` dan `ipc/handle_passing/` hanya bergantung pada `platform/` + `runtime/`, sedangkan `ipc/named_pipe/` diizinkan memanggil helper `pub(crate)` di `runtime/` maupun `win32::kernel32` (`OverlappedLayout`, `complete_overlapped_io*`, `win64_create_thread`, `win64_set/reset_event`, `win64_virtual_alloc/free`) selama refactor *behavior-preserving* ini agar tidak perlu menciptakan abstraksi trait baru yang berisiko mengubah perilaku async/OVERLAPPED.

### Ketetapan Teknis Pasca Builder Check (Keputusan Arsitek untuk Ditinjau User)
1. **Arah ketergantungan lapisan `linux-host`:** `platform/` bebas total dari `win32/` (`traced_stub.rs` dipindah ke `runtime/traced_stub.rs`), sedangkan `ipc/named_pipe/` tetap boleh memanggil helper `pub(crate)` `runtime/` & `win32::kernel32` untuk menjaga 100% *behavior-preserving* tanpa operasi trait besar.
2. **Aturan `AGENTS.md` §10.2 diselaraskan dengan pohon §5:** invarian utamanya adalah **1 rumah kanonik & 1 resolver per DLL** (folder sendiri `win32/<dll>/` untuk DLL besar, folder keluarga untuk `msvcrt`/`crypt32`/`shell`/`ole`/`input_api`, `win32/misc/` untuk stub tipis, dan `backend/vulkan/` untuk `vulkan-1.dll`).
3. **Penempatan eksak 3 DLL khusus di `linux-host`:** `opengl32.dll` (9 simbol) dan fallback `dinput8.dll` (1 simbol `E_NOINTERFACE` untuk `win64-runner` non-grafis) masuk ke `win32/misc/system_stubs.rs`; `dwrite.dll` disatukan utuh ke `win32/dwrite/mod.rs` termasuk `DWRITE_PE_STUB` 4 KiB dan `dwrite_module_handle()` (tidak lagi terpisah di `desktop_stubs.rs`).
4. **Satu tabel handle `linux_host::win32::handles` (`0x01..0x3F`) lintas crate:** mencakup seluruh konstanta `BUILTIN_*_HANDLE` termasuk 7 handle milik `wayland-runner` (`USER32`, `GDI32`, `VULKAN1`, `OLE32`, `OLEAUT32`, `WINHTTP`, `XINPUT`) + slot `0x32` dicadangkan khusus `dwrite_module_handle()`, disertai unit test keunikan nol bentrok.
5. **Lingkup audit larangan penamaan (`AGENTS.md` §10.4):** berlaku ketat atas **nama folder, nama file, dan pengidentifikasi kode Rust** (`mod`, `struct`, `enum`, `const`, `fn`, nama test — termasuk mengganti `MILESTONE_ZERO_SYMBOLS` dan 3 nama test yang memuat `starrail`/`zfgamebrowser`), mengecualikan istilah ABI audio Win32 (`waveOut*`/`waveIn*`/`WaveFormat*`), nama teknologi generik (`cef`, `dxvk`, dst.), komentar historis lama yang tidak disentuh, serta string literal path fixture/disk (`fixtures/windows-m*`, `/mnt/SSD_Data/GAME/...`).

---

## 5. Peta Arsitektur Target per Crate

### 5.1 `crates/windows-runtime/src/` (`15.408` baris, `#![no_std]`, Miri-verified)

```text
crates/windows-runtime/src/
├── lib.rs                      # Deklarasi 5 domain + re-export publik kanonik
├── core/
│   ├── mod.rs
│   ├── nt_types.rs             # (dari nt_types.rs)
│   ├── handle_table.rs         # (dari handle_table.rs)
│   ├── virtual_memory.rs       # (dari virtual_memory.rs)
│   ├── module_table.rs         # (dari module_table.rs)
│   ├── path.rs                 # (dari path.rs)
│   ├── unicode.rs              # (dari unicode.rs)
│   ├── compat_config.rs        # (dari compat_config.rs)
│   ├── diagnostics.rs          # (dari diagnostics.rs)
│   ├── trace_filter.rs         # (dari trace_filter.rs)
│   └── unwind/                 # (pecah unwind.rs 1.202 baris)
│       ├── mod.rs              # X64Context, UnwindInfoHeader, UnwindError
│       ├── parser.rs           # parse_unwind_header, parse_unwind_handler
│       ├── step.rs             # unwind_frame, unwind_frame_at_offset
│       └── tests.rs
├── sync/
│   ├── mod.rs
│   ├── ntsync.rs               # (dari ntsync.rs)
│   ├── iocp_types.rs           # (dari iocp_types.rs)
│   ├── service_table.rs        # (dari service_table.rs)
│   └── device_namespace.rs     # (dari device_namespace.rs)
├── input/
│   ├── mod.rs
│   ├── input_fabric.rs         # (dari input_fabric.rs)
│   ├── cursor_bitmap.rs        # (dari cursor_bitmap.rs)
│   ├── xinput_types.rs         # (dari xinput_types.rs)
│   ├── window_types/           # (pecah window_types.rs 1.098 baris)
│   │   ├── mod.rs              # Konstanta WM_*/WS_*/GWL_*, layout ABI
│   │   ├── queue.rs            # MessageQueue, RawMouseQueue, KeyStateTable
│   │   ├── registry.rs         # WindowRegistry, WindowClassRecord, WindowRecord
│   │   └── tests.rs
│   └── hid_gamepad/            # (pecah hid_gamepad.rs 1.256 baris)
│       ├── mod.rs              # CanonicalGamepadState, GUID, assign_universal_hid_ids
│       ├── abi.rs              # Struct #[repr(C)] DInput8 & HID + size/offset asserts
│       ├── codec.rs            # Encoder/decoder laporan HID 16B & output rumble 8B
│       └── tests.rs
├── net_crypto/
│   ├── mod.rs
│   ├── net_types.rs            # (dari net_types.rs)
│   ├── crypto_types.rs         # (dari crypto_types.rs)
│   ├── cert_pem.rs             # (dari cert_pem.rs)
│   └── crt_helpers.rs          # (dari crt_helpers.rs)
└── symbols/                    # (pecah symbol_registry.rs 2.499 baris + ganti nama 7 tabel wave*)
    ├── mod.rs                  # Re-export SymbolRegistry, SymbolId, SymbolEntry, ImportAuditReport
    ├── types.rs                # SymbolId (tanpa varian Wave*), SymbolEntry, OrdinalSymbolEntry, SymbolStatus
    ├── aliases.rs              # canonicalize_library_name (api-ms-win-*, kernelbase, appmodel, dll.)
    ├── registry.rs             # Implementasi SymbolRegistry::new/resolve/audit + konstruktor domain
    ├── catalog_base.rs         # Dasar (dulu MILESTONE_ZERO + WAVE_ONE_A..C)
    ├── catalog_graphics.rs     # Grafis/DXVK/Wayland dasar (dulu WAVE_TWO_A + WAVE_TWO_B)
    ├── catalog_os_core.rs      # (dulu wave3a_symbols.rs — 361 named + 16 ordinals)
    ├── catalog_net_media.rs    # (dulu wave3b_symbols.rs — 259 named + 44 ordinals)
    ├── catalog_input_xinput.rs # (dulu wave3c_symbols.rs — 27 named + 18 ordinals)
    ├── catalog_sdk_crypto.rs   # (gabungan wave4a_symbols.rs + wave4c_symbols.rs — 87 named + 12 ordinals)
    ├── catalog_crt_plugins.rs  # (dulu wave5a_symbols.rs — 272 named)
    ├── catalog_browser_gui.rs  # (dulu wave5b_symbols.rs — 464 named + 20 ordinals)
    └── tests.rs                # Seluruh unit test SymbolRegistry (tanpa nama wave_*)
```

**Konvensi Penggantian Nama `SymbolId` & Konstruktor `SymbolRegistry` (Nol Nama `wave*`):**

| Nama Lama | Nama Kanonik Baru |
|---|---|
| `SymbolId::WaveThreeA` / `WaveThreeAOrdinal` | `SymbolId::OsCore` / `SymbolId::OsCoreOrdinal` |
| `SymbolId::WaveThreeB` / `WaveThreeBOrdinal` | `SymbolId::NetMedia` / `SymbolId::NetMediaOrdinal` |
| `SymbolId::WaveThreeC` / `WaveThreeCOrdinal` | `SymbolId::InputXInput` / `SymbolId::InputXInputOrdinal` |
| `SymbolId::WaveFourA` + `WaveFourC` / `WaveFourCOrdinal` | `SymbolId::SdkCrypto` / `SymbolId::SdkCryptoOrdinal` |
| `SymbolId::WaveFiveA` | `SymbolId::CrtPlugins` |
| `SymbolId::WaveFiveB` / `WaveFiveBOrdinal` | `SymbolId::BrowserGui` / `SymbolId::BrowserGuiOrdinal` |
| `SymbolRegistry::milestone_zero()` | `SymbolRegistry::minimal()` |
| `SymbolRegistry::wave_one_a/b/c()` | `SymbolRegistry::crt_core()`, `threads_vm()`, `seh_core()` |
| `SymbolRegistry::wave_two_a/b()` | `SymbolRegistry::dxvk_prep()`, `graphics_base()` |
| `SymbolRegistry::wave_three_a/b/c()` | `SymbolRegistry::os_core()`, `net_media()`, `input_xinput()` |
| `SymbolRegistry::wave_four_a/c()` | `SymbolRegistry::loader_ext()`, `sdk_crypto()` |
| `SymbolRegistry::wave_five_a()` | `SymbolRegistry::crt_plugins()` |
| `SymbolRegistry::wave_five_b()` | **`SymbolRegistry::full()`** *(konstruktor utama runner & inspect)* |

*(Catatan: `crates/windows-runtime/src/lib.rs` tetap mengekspor ulang seluruh tipe domain inti di akar crate agar impor lintas-crate ringkas, dan tidak mengekspor modul `wave*_symbols` maupun konstanta `WAVE_*_SYMBOLS`.)*

---

### 5.2 `crates/linux-host/src/` (`62.780` baris, `#![no_std]`)

```text
crates/linux-host/src/
├── lib.rs                      # Deklarasi 4 subsistem + re-export publik bersih
├── platform/
│   ├── mod.rs
│   ├── allocator.rs            # (dari allocator.rs)
│   ├── ntsync_device.rs        # (dari ntsync_device.rs)
│   ├── filesystem.rs           # (dari filesystem.rs)
│   ├── crash_handler.rs        # (dari crash_handler.rs)
│   ├── seh_host.rs             # (dari seh_host.rs)
│   ├── trap_thunk.rs           # (dari trap_thunk.rs)
│   └── syscall/                # (pecah syscall.rs 2.596 baris)
│       ├── mod.rs              # Errno, FileDescriptor, konstanta, raw syscall asm
│       ├── io.rs               # openat, read, write, pread, lseek, stat, dir, fcntl, ioctl, poll
│       ├── mem.rs              # mmap, munmap, mprotect, madvise, memfd_create
│       ├── proc.rs             # clone, exit, wait, kill, prctl, arch_prctl, getpid/tid, clock
│       ├── net.rs              # socket, bind, connect, listen, accept4, sendmsg, recvmsg, sockopt
│       ├── sync.rs             # futex, eventfd2, nanosleep, sched_yield
│       └── tests.rs
├── runtime/
│   ├── mod.rs
│   ├── state.rs                # RuntimeState, ActiveRuntimeGuard, ACTIVE_RUNTIME_TEST_LOCK, trace/error (ekstrak dari win64_api.rs)
│   ├── traced_stub.rs          # (dari traced_stub.rs — memakai runtime::state::{set_last_error_code, trace_matches_module})
│   ├── image_loader.rs         # (dari image_loader.rs — memanggil win32::register_core_builtins)
│   ├── process_manager.rs      # (dari process_manager.rs)
│   ├── process_heap.rs         # (dari process_heap.rs)
│   ├── job_object.rs           # (dari job_object.rs)
│   ├── hid_hook.rs             # (dari hid_hook.rs)
│   ├── sync_primitives/        # (pecah sync_primitives.rs 1.069 baris bila > 1.000 baris atau pisah tests.rs)
│   │   ├── mod.rs
│   │   └── tests.rs
│   ├── module_loader/          # (pecah module_loader.rs 2.445 baris)
│   │   ├── mod.rs
│   │   ├── loader.rs           # LoadLibrary, pencarian disk/builtin FallbackAfterDisk, refcount
│   │   ├── imports.rs          # Resolusi IAT, forwarder, trap stub
│   │   ├── tls.rs              # Static TLS propagation & DllMain dispatch
│   │   └── tests.rs
│   └── thread/                 # (gabung & pecah thread_context 2.023 + thread_manager 1.463 + thread_suspend 605)
│       ├── mod.rs
│       ├── teb_peb.rs          # Layout TEB/PEB/PEB_LDR_DATA/KUSER_SHARED_DATA & GS setup
│       ├── context.rs          # ThreadContext & lifecycle slot
│       ├── manager.rs          # ThreadManager, RawCloneSpawner, bootstrap child thread
│       ├── suspend.rs          # Signal-based SuspendThread/ResumeThread
│       └── tests.rs
├── ipc/
│   ├── mod.rs
│   ├── namespace.rs            # (dari ipc_namespace.rs)
│   ├── handle_passing/         # (pecah ipc_handle_passing.rs 1.182 baris -> mod.rs + tests.rs)
│   │   ├── mod.rs
│   │   └── tests.rs
│   └── named_pipe/             # (EKSTRAK mesin Named Pipe AF_UNIX keluar dari cef_os_wave5b.rs!)
│       ├── mod.rs              # Pipe table, server/client AF_UNIX, cancel_eventfd, OVERLAPPED
│       ├── io.rs               # ReadFile/WriteFile/PeekNamedPipe/WaitNamedPipe/Disconnect
│       └── tests.rs
└── win32/
    ├── mod.rs                  # register_core_builtins()
    ├── handles.rs              # Peta tunggal seluruh BUILTIN_*_HANDLE (0x01..0x3F lintas linux-host & wayland-runner; slot 0x32 dicadangkan untuk dwrite_module_handle()) + test keunikan
    ├── kernel32/               # (MENYATUKAN win64_api + kernel32_wave3a + kernel32_wave3a_stubs + iocp_threadpool_api + os_wave5a::k32 + cef_os_wave5b::k32)
    │   ├── mod.rs              # Resolver tunggal resolve_kernel32_symbol + handler_address
    │   ├── memory.rs           # VirtualAlloc/Free/Protect/Query, Heap*, Global*/Local*
    │   ├── file.rs             # CreateFile*, ReadFile, WriteFile, FindFirst/Next, Move/Copy/Delete
    │   ├── path_env.rs         # GetModuleFileName, CurrentDirectory, Env vars, CommandLine, GetFinalPathName
    │   ├── mapping.rs          # CreateFileMapping*, OpenFileMapping*, MapViewOfFile*, UnmapViewOfFile
    │   ├── sync.rs             # Event/Mutex/Semaphore NTSync, WaitFor*, CriticalSection, SRWLock, CondVar, InitOnce
    │   ├── process.rs          # CreateProcess*, OpenProcess, ExitProcess, TerminateProcess, JobObject APIs, Toolhelp
    │   ├── thread.rs           # CreateThread, OpenThread, Suspend/Resume, Affinity, Priority, ExecutionState
    │   ├── module.rs           # LoadLibrary*, GetProcAddress, GetModuleHandleEx, FreeLibrary*
    │   ├── tls_fls.rs          # TlsAlloc/Get/Set/Free, FlsAlloc/Get/Set/Free
    │   ├── time_locale.rs      # QPC, SystemTime/FileTime, TimeZone, Locale/CodePage, MultiByte/WideChar
    │   ├── seh.rs              # RtlUnwindEx, RtlVirtualUnwind, VEH, RaiseException, GrowableFunctionTable
    │   ├── iocp_timer.rs       # IOCP, Threadpool, SetWaitableTimer, OVERLAPPED completion (dari iocp_threadpool_api.rs)
    │   ├── pipe_io.rs          # Win32 wrapper CreateNamedPipe/ConnectNamedPipe/CreatePipe ke ipc::named_pipe
    │   ├── console_sysinfo.rs  # Console I/O, GetSystemInfo, GetVersion*, VerifyVersionInfo, LogicalProcessorInfo
    │   ├── stubs.rs            # Traced stubs dingin kernel32
    │   └── tests/              # Pecahan test kernel32 (core, file_mapping, iocp_timer, process_sync)
    ├── ntdll/
    │   ├── mod.rs              # Resolver tunggal resolve_ntdll_symbol (dari dxvk_support_api + cef_os_wave5b + win64_api)
    │   ├── query.rs            # NtQuerySystemInformation, NtQueryInformationProcess/Thread, NtQueryObject, NtQuerySection
    │   ├── rtl.rs              # Rtl* strings, security, time, backtrace, SRW/CS forwarders
    │   └── tests.rs
    ├── advapi32/               # (MENYATUKAN dxvk_support_api::advapi32 + os_builtins_wave3a::reg + token_crypto_wave5c + scm_device_api + os_wave5a + cef_os_wave5b)
    │   ├── mod.rs              # Resolver tunggal resolve_advapi32_symbol
    │   ├── registry.rs         # Persistent registry backing + RegOpen/Query/Set/Enum*
    │   ├── security_acl.rs     # SID, ACL, SecurityDescriptor, Impersonate/RevertToSelf
    │   ├── token.rs            # OpenProcessToken, GetTokenInformation
    │   ├── crypto_legacy.rs    # CryptAcquireContext*, CryptCreateHash/HashData/GetHashParam
    │   ├── scm.rs              # OpenSCManager, Create/Open/Start/ControlService, DeviceIoControl namespace (dari scm_device_api.rs)
    │   ├── stubs.rs            # EventRegister/Write/SetInformation & traced stubs dingin
    │   └── tests.rs
    ├── msvcrt/                 # (MENYATUKAN msvcrt_api.rs + crt_wave5a.rs)
    │   ├── mod.rs              # Resolver msvcrt, vcruntime140, msvcp140, concrt140
    │   ├── memory_io.rs        # malloc/free/realloc, FILE* stdio, printf/snprintf
    │   ├── string_math.rs      # str*/wcs*/mem*, qsort, strto*, math helpers
    │   ├── ucrt.rs             # Simbol UCRT (__acrt_iob_func, onexit, initterm, seh_filter)
    │   ├── vcruntime.rs        # 15 simbol vcruntime140.dll (FallbackAfterDisk)
    │   ├── stl_stubs.rs        # Fallback traced stubs msvcp140.dll & concrt140.dll
    │   └── tests.rs
    ├── ws2_32/                 # (pecah ws2_32_api.rs 3.548 baris + os_wave5a + cef_os_wave5b)
    │   ├── mod.rs              # Resolver tunggal resolve_ws2_32_symbol (named + ordinal)
    │   ├── socket.rs           # socket, bind, connect, send/recv, ioctlsocket, setsockopt
    │   ├── reactor.rs          # select, WSAPoll, WSAEventSelect, WSAEnumNetworkEvents, OVERLAPPED socket
    │   ├── dns.rs              # getaddrinfo, DnsResolver trait, inet_pton/ntop, FirstRequestGate
    │   └── tests.rs
    ├── crypt32/                # (pecah crypto_wintrust_api.rs 2.080 + crypto_provider.rs 909 + bcrypt dari os_builtins/os_wave5a)
    │   ├── mod.rs              # Resolver crypt32, wintrust, bcrypt
    │   ├── provider.rs         # Trait CryptoProvider & CryptoVerifier
    │   ├── cert_store.rs       # CertOpenStore, CERT_CONTEXT, deferred CertCloseStore, PEM/DER
    │   ├── cert_chain.rs       # CertGetCertificateChain, CertVerifyCertificateChainPolicy, CERT_INFO
    │   ├── wintrust.rs         # WinVerifyTrust, CryptCATAdmin*
    │   ├── bcrypt.rs           # BCryptOpenAlgorithmProvider, Hash, Symmetric/AES-GCM, GenRandom
    │   └── tests.rs
    ├── dwrite/                 # (satukan dwrite_com.rs 3.032 + truetype.rs 1.326 + DWRITE_PE_STUB/dwrite_module_handle dari cef_thin_modules_wave5b.rs)
    │   ├── mod.rs              # DWRITE_PE_STUB (4 KiB PE64 valid), dwrite_module_handle(), resolve_dwrite_symbol, DWriteCreateFactory, state & vtables
    │   ├── factory.rs          # IDWriteFactory, custom collections, LocalLoader/MemoryLoader
    │   ├── font_face.rs        # IDWriteFontCollection/Family/Font/FontFace/FontFile/Stream
    │   ├── glyph_run.rs        # IDWriteGlyphRunAnalysis, RenderingParams, LocalizedStrings
    │   ├── tests.rs
    │   └── truetype/
    │       ├── mod.rs          # SfntFont, header & table directory, font/glyph metrics
    │       ├── cmap.rs         # Format 0/4/12 Unicode -> GID lookup
    │       ├── glyf.rs         # Dekode kontur simple & composite glyph
    │       ├── rasterizer.rs   # Rasterizer scanline anti-aliased
    │       └── tests.rs
    ├── shell/                  # (satukan shell32 & shlwapi dari os_builtins_wave3a + os_wave5a + cef_os_wave5b)
    │   ├── mod.rs
    │   ├── shell32.rs          # CommandLineToArgvW, SHGetFolderPath/KnownFolderPath, ordinal #680, dll.
    │   ├── shlwapi.rs          # Path*, Str*, ordinal #437, dll.
    │   └── tests.rs
    └── misc/                   # DLL pendukung kecil & thin stubs terkelompok rapi
        ├── mod.rs
        ├── secur32.rs          # InitSecurityInterfaceA/W SSPI table + security.dll alias
        ├── iphlpapi.rs         # GetAdaptersAddresses (/etc/resolv.conf DNS) + stubs
        ├── setupapi_base.rs    # Fallback non-HID setupapi.dll (dari dxvk_support_api + os_builtins_wave3a)
        ├── version.rs          # GetFileVersionInfo* (dari dxvk_support_api)
        ├── cfgmgr32.rs         # 11 stubs cfgmgr32.dll
        ├── winmm.rs            # timeGetTime, multimedia timer & waveOut stubs (dari media_stubs_wave3b + cef_os_wave5b)
        ├── system_stubs.rs     # opengl32 (9 simbol), dinput8_fallback (E_NOINTERFACE untuk win64-runner), dbghelp, normaliz, powrprof, wlanapi, wldap32, userenv, wininet, hid_fallback, imm32, psapi, propsys, avrt, mfplat, rpcrt4
        ├── desktop_stubs.rs    # 19 thin modules CEF/desktop selain dwrite (dari cef_thin_modules_wave5b.rs)
        └── tests.rs
```

---

### 5.3 `crates/wayland-runner/src/` (`34.462` baris, `std` + `dlopen`)

```text
crates/wayland-runner/src/
├── main.rs                     # Entrypoint, wiring RunnerOptions + backend + win32::graphics_builtins()
├── cli.rs                      # (ekstrak parser argumen run/inspect dari main.rs agar main.rs <= 400 baris)
├── backend/
│   ├── mod.rs
│   ├── wayland/                # (pecah wayland_client.rs 4.532 + wayland_protocol.rs 1.447)
│   │   ├── mod.rs              # WaylandConnection facade & WaylandInputEvent
│   │   ├── protocol/           # (pecah wayland_protocol.rs 1.447 baris)
│   │   │   ├── mod.rs          # DynWayland loader, opcodes, interface descriptors
│   │   │   ├── listeners.rs    # Struct listener #[repr(C)] + size_of asserts
│   │   │   └── tests.rs
│   │   ├── scale.rs            # FractionalScale120, konversi koordinat fisik <-> logis
│   │   ├── connection.rs       # connect/disconnect, registry global binding, roundtrip/pump
│   │   ├── window.rs           # create_window, resize, fullscreen, xdg_toplevel_icon_v1, destroy
│   │   ├── input_listeners.rs  # Callback wl_pointer v8 frame/axis_value120, wl_keyboard, relative_pointer
│   │   ├── pointer_constraints.rs # lock_pointer, confine_pointer, set_cursor_position_hint
│   │   ├── cursor_cache.rs     # wl_shm 16-slot FNV-1a LRU cursor backing + cursor_shape_v1
│   │   ├── clipboard.rs        # wl_data_device / wl_data_source / wl_data_offer
│   │   └── tests.rs
│   ├── vulkan/
│   │   ├── mod.rs
│   │   ├── bridge.rs           # (dari vulkan_bridge.rs — 874 baris)
│   │   └── thunks.rs           # (dari vulkan_thunks.rs — @generated by scripts/gen_vulkan_thunks.py)
│   ├── audio/
│   │   ├── mod.rs
│   │   └── pipewire.rs         # (dari pipewire_audio.rs — 662 baris)
│   ├── input/
│   │   ├── mod.rs
│   │   ├── hub/                # (pecah input_hub.rs 1.319 baris -> mod.rs + raw_input.rs + tests.rs)
│   │   │   ├── mod.rs
│   │   │   ├── raw_input.rs
│   │   │   └── tests.rs
│   │   ├── evdev/              # (pecah evdev_hub.rs 1.182 baris -> mod.rs + tests.rs)
│   │   │   ├── mod.rs
│   │   │   └── tests.rs
│   │   └── xkb.rs              # (dari xkb_keymap.rs — 495 baris)
│   ├── process/
│   │   ├── mod.rs
│   │   ├── spawner.rs          # (dari posix_spawner.rs — 737 baris)
│   │   ├── ipc_peer_server.rs  # (dari ipc_peer_server.rs — 194 baris)
│   │   ├── exe_icon.rs         # (dari exe_icon.rs — 258 baris)
│   │   └── ffi.rs              # (dari ffi.rs — 273 baris)
│   └── net_crypto/
│       ├── mod.rs
│       └── hooks.rs            # (dari net_crypto_hooks.rs — 846 baris)
└── win32/
    ├── mod.rs                  # graphics_builtins() tunggal untuk seluruh DLL di wayland-runner
    ├── user32/                 # (MENYATUKAN user32_api.rs 7.860 + user32_wave5b.rs 762)
    │   ├── mod.rs              # Resolver tunggal resolve_user32_symbol
    │   ├── state.rs            # User32State, state_lock, per-thread queues, pump_wayland_into_state
    │   ├── window.rs           # RegisterClass*, CreateWindowEx*, ShowWindow, SetWindowPos, DestroyWindow, props
    │   ├── message_pump.rs     # PeekMessage, GetMessage, DispatchMessage, SendMessage, PostMessage, SetTimer/KillTimer
    │   ├── input.rs            # GetAsyncKeyState, RawInput APIs, ClipCursor, SetCapture, DragDetect, RegisterDeviceNotification
    │   ├── cursor.rs           # LoadCursor, CreateIconIndirect, SetCursor, ShowCursor, DestroyCursor, GetIconInfo
    │   ├── clipboard.rs        # Open/Close/Empty/Get/SetClipboardData
    │   ├── display.rs          # EnumDisplayMonitors, GetMonitorInfo, EnumDisplaySettings*, GetSystemMetrics
    │   ├── system_info.rs      # SystemParametersInfoW (NCM + FontSmoothing), GetClassName*, GetClassInfoEx*
    │   ├── format.rs           # wvsprintfA/W, wsprintfA/W
    │   ├── stubs.rs            # Traced stubs dingin user32 (dari user32_wave5b.rs)
    │   └── tests/              # Pecahan test user32 (window_msg, input_raw, cursor_clipboard, display_sys)
    ├── gdi32/                  # (MENYATUKAN gdi32_api.rs + gdi_bitmap.rs + gdi32_wave5b.rs)
    │   ├── mod.rs              # Resolver tunggal resolve_gdi32_symbol
    │   ├── dc_font.rs          # GetDeviceCaps, CreateFontIndirect*, GetObjectW, GetTextMetricsW, SelectObject, DeleteObject
    │   ├── bitmap_dib.rs       # CreateDIBSection, CreateBitmap, CreateCompatibleBitmap, Get/SetDIBits (dari gdi_bitmap.rs)
    │   ├── stubs.rs            # Traced stubs dingin gdi32 (dari gdi32_wave5b.rs)
    │   └── tests.rs
    ├── winhttp/                # (pecah winhttp_api.rs 2.209 baris)
    │   ├── mod.rs              # Resolver tunggal resolve_winhttp_symbol
    │   ├── session.rs          # WinHttpOpen, Connect, SetOption, Proxy, CrackUrl
    │   ├── request.rs          # WinHttpOpenRequest, SendRequest, WriteData, ReceiveResponse, QueryHeaders, ReadData
    │   ├── tls_transport.rs    # HTTP/HTTPS transport OpenSSL + callback dispatch
    │   └── tests.rs
    ├── ole/                    # (pecah ole_com_api.rs 1.886 baris)
    │   ├── mod.rs              # Resolver ole32, oleaut32 (named + 22 ordinals), mmdevapi/WASAPI
    │   ├── com_core.rs         # CoInitializeEx, CoCreateInstance, CoTaskMem*, RoInitialize
    │   ├── oleaut32.rs         # SysAllocString*, Variant*, SafeArray*, ordinals
    │   ├── wasapi.rs           # IMMDeviceEnumerator, IAudioClient, IAudioRenderClient (terhubung backend::audio::pipewire)
    │   └── tests.rs
    └── input_api/
        ├── mod.rs
        ├── xinput.rs           # (dari xinput_api.rs — 331 baris)
        ├── hid.rs              # (dari hid_api.rs — 962 baris -> pisah tests.rs bila total > 1.000)
        ├── setupapi_hid.rs     # (dari setupapi_hid_api.rs — 1.091 baris -> mod.rs + tests.rs)
        └── dinput8/            # (pecah dinput8_api.rs 1.462 baris)
            ├── mod.rs          # DirectInput8Create, GUID, vtable IDirectInput8A/W
            ├── device.rs       # IDirectInputDevice8A/W vtable & lifecycle
            ├── state.rs        # Proyeksi Mouse/Keyboard/Gamepad, EnumObjects, Properties
            └── tests.rs
```

### 5.4 `crates/portable-executable/` & `crates/executable-runner/`
- **`crates/portable-executable/src/`:** 10 file (`2.726` baris total, terbesar `596` baris, `0` nama `wave*`) — **sudah memenuhi 100% aturan baru**, tidak diubah.
- **`crates/executable-runner/`:**
  - `src/` (`707` baris total, terbesar `364` baris): perbarui referensi `SymbolRegistry::wave_five_b()` → `SymbolRegistry::full()` dan impor jalur baru `linux_host::*`.
  - `tests/end_to_end.rs` (`1.273` baris, 36 test E2E dengan awalan `wave_*`): pecah menjadi 4 berkas uji berdomain + helper bersama:
    - `tests/common/mod.rs` (helper runner/fixture/assert bersama)
    - `tests/e2e_cli_inspect.rs` (CLI parsing, inspect minimal/missing, static binary check)
    - `tests/e2e_runtime_core.rs` (CRT/FS/TLS, module loader, threads/sync/VM, SEH unwind, DXVK prep)
    - `tests/e2e_process_ipc_net.rs` (prefix/child process, net/wintrust/msgloop/wasapi, xinput/vulkan override, loader forward, SCM/device I/O)
    - `tests/e2e_plugins_compat.rs` (crypto/IOCP/timer/WinHTTP, DInput8/UCRT/FallbackAfterDisk, CEF ordinals, token/CryptoAPI/wvsprintf, serta 3 gerbang audit `0 missing` OS penuh)
    - Seluruh 36 test dipertahankan 100% cakupannya dengan nama fungsi berbasis domain (nol awalan `wave_*`).

---

## 6. Rancangan Pembaruan `AGENTS.md` (Penambahan `## 10`)

Tambahkan bagian baru di akhir [AGENTS.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/AGENTS.md) (tanpa melonggarkan §1–§9):

- **Judul:** `## 10. Arsitektur Direktori, Penamaan Domain/DLL, & Batas Ukuran File`
- **Isi permanen:**
  1. **Peta Direktori Kanonik:** Ringkasan 5 crate dan fungsi tiap folder (`windows-runtime/{core,sync,input,net_crypto,symbols}`, `linux-host/{platform,runtime,ipc,win32/...}`, `wayland-runner/{backend/<subsistem>,win32/...}`).
  2. **Satu Rumah Kanonik per DLL Windows:** Satu DLL dilarang tersebar di beberapa folder berbeda dan wajib memiliki tepat satu resolver publik (`resolve_<dll>_symbol`). DLL utama (> ~300 baris) menempati `win32/<dll>/mod.rs`; keluarga DLL terkait erat menempati folder domain bersama (`msvcrt/`, `crypt32/`, `shell/`, `ole/`, `input_api/`); DLL tipis/stub kecil dikelompokkan di `win32/misc/` dan dipromosikan ke folder sendiri bila bertumbuh; `vulkan-1.dll` berada di `backend/vulkan/` dan didaftarkan lewat `win32/mod.rs`.
  3. **Batas Ukuran File (Anti-*God-File*):**
     - Soft target: `<= 600` baris per file `.rs`.
     - Hard cap: `<= 1.000` baris kode produksi non-test dan `<= 1.200` baris total file (termasuk test). Bila unit test membesar, wajib dipisah ke `tests.rs` atau `tests/` di dalam modul yang sama.
     - Satu-satunya pengecualian adalah file hasil generator mesin yang memiliki penanda `//! @generated by scripts/...` pada baris ke-2 (seperti `crates/wayland-runner/src/backend/vulkan/thunks.rs`).
  4. **Larangan Penamaan Historis & Spesifik Game:** Dilarang memakai label `wave*`, `m1..m9`, `phase*`, `round*`, `MILESTONE_*`, atau nama judul game tertentu pada nama folder, file, modul, tipe, fungsi, konstanta, maupun nama test di dalam `crates/`. Pengecualian eksplisit: istilah resmi ABI Win32 (`WAVEFORMATEX`, `waveOut*`, `waveIn*`), nama teknologi generik (`cef`, `dxvk`, `wayland`, `vulkan`, `pipewire`, `xinput`, `dinput8`, `hid`, `wasapi`, `ntsync`), serta string literal path menuju `fixtures/windows-m*` atau direktori uji lokal disk.
  5. **Alur Baku Ekspansi Multi-Game (Menambah DLL / Subsistem Baru):**
     - Cek apakah DLL murni non-grafis (`linux-host/src/win32/`) atau membutuhkan Wayland/Vulkan/PipeWire/evdev/OpenSSL `std` (`wayland-runner/src/win32/`).
     - Alokasikan slot `BUILTIN_*_HANDLE` unik pada peta sentral `linux_host::win32::handles` (pastikan test keunikan lulus; jangan timpa slot `0x32` milik `dwrite_module_handle()`).
     - Daftarkan 1 baris pada `register_core_builtins` / `graphics_builtins` (pilih `OverrideDisk` vs `FallbackAfterDisk` sesuai kebutuhan redistributable).
     - Tambahkan simbol ke katalog domain di `windows-runtime/src/symbols/`.
     - Wajib TDD (RED → GREEN) + Miri (untuk `windows-runtime`/`portable-executable`) + Clippy `-D warnings`.

---

## 7. Strategi Eksekusi Bertahap Aman (5 Fase Independen)

Setiap fase adalah unit kerja *behavior-preserving* yang diakhiri commit bersih dan **wajib lulus seluruh gerbang kompilasi & test sebelum lanjut ke fase berikutnya**:

| Fase | Ruang Lingkup | Gerbang Verifikasi Wajib |
|---|---|---|
| **Fase 1** | Perbarui `AGENTS.md` (§10) + restrukturisasi `crates/windows-runtime` (5 folder domain, pecah 4 file >1k baris, hapus seluruh nama `wave*`, perbarui pemanggil `SymbolRegistry::full()` & `SymbolId::*` di seluruh workspace). | `cargo test --workspace -- --test-threads=1` (518 PASS), `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +nightly miri test -p portable-executable -p windows-runtime` (**120/120 PASS, 0 UB**). |
| **Fase 2** | Restrukturisasi fondasi `crates/linux-host` (`platform/`, `runtime/`, `ipc/` — pecah `syscall.rs`, ekstrak `runtime/state.rs`, pecah `module_loader` & `thread`, ekstrak `ipc/named_pipe/`). | `cargo test --workspace -- --test-threads=1`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release -p executable-runner` (`readelf -d` 100% statis). |
| **Fase 3** | Restrukturisasi `crates/linux-host/src/win32/` (satukan seluruh DLL ke `kernel32/`, `ntdll/`, `advapi32/`, `msvcrt/`, `ws2_32/`, `crypt32/`, `dwrite/`, `shell/`, `misc/`; hapus seluruh file `*_wave*` di `linux-host`). | `cargo test --workspace -- --test-threads=1`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release --workspace` (`win64-runner` 100% statis), audit ukuran file & nol-`wave` di `linux-host`. |
| **Fase 4** | Restrukturisasi `crates/wayland-runner` (`cli.rs`, `backend/{wayland,vulkan,audio,input,process,net_crypto}`, `win32/{user32,gdi32,winhttp,ole,input_api}`; hapus `user32_wave5b`/`gdi32_wave5b`; sinkronkan penanda `@generated` di `scripts/gen_vulkan_thunks.py`). | `cargo test --workspace -- --test-threads=1`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release --workspace`, audit ukuran file & nol-`wave` di `wayland-runner`. |
| **Fase 5** | Pemecahan `crates/executable-runner/tests/end_to_end.rs` (4 berkas E2E domain + `common/mod.rs`, nol awalan `wave_*`), audit akhir menyeluruh seluruh 5 crate (`AGENTS.md` §1–§10: nol file non-generated > 1.000 baris produksi / > 1.200 total, nol nama historis `wave*`, nol `#[allow]`, nol `.unwrap()` inti, 100% header baris 1), Miri penuh, release build penuh, dan **1 smoke test live `StarRail.exe`** (verifikasi frame DX11 + input + audio + Pengumuman 0 regresi). | Seluruh gerbang otomatis 100% PASS + bukti live `vkQueuePresentKHR` & 0 crash + laporan ringkas penutupan refactor. |

---

## 8. Ruang Keputusan yang Diserahkan kepada Builder

- Rincian pembagian fungsi individual antar sub-file di dalam folder tiap DLL (misalnya pembagian tepat antara `kernel32/file.rs` vs `kernel32/path_env.rs` atau `user32/window.rs` vs `user32/system_info.rs`) selama tiap file mematuhi batas `<= 1.000` baris produksi / `<= 1.200` total, `dead_code = "deny"`, dan nol perubahan perilaku.
- Jumlah file test pecahan di dalam sub-folder `tests/` (mis. `kernel32/tests/` atau `user32/tests/`) selama tidak ada file test > 1.200 baris dan isolasi lock `ACTIVE_RUNTIME_TEST_LOCK` tetap terjaga.
- Urutan mikro commit di dalam tiap fase (boleh 1 commit per subsistem/DLL agar `git log` dan `git mv` mudah ditinjau).
- Cara menjaga penataan `use` internal (`super::*` vs impor eksplisit) selama nol warning `unused`/`dead_code`.
