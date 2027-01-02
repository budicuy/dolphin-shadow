# Desain Wave 2: Pemangkasan Kode Redundan & Konsolidasi Helper Reusable

- **Tanggal:** 2027-01-02
- **Status:** Approved (disetujui user 2027-01-02 — siap masuk `/writing-plans`)
- **Lingkup Workspace:** Seluruh 5 crate (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `wayland-runner`) + pembersihan root repo
- **Prasyarat Eksekusi:** **Dijalankan secara berurutan tepat SETELAH Wave 1 selesai di-merge ke `main`** (sehingga `crates/linux-host/src/debug/{mod,trace,stub_log,call_ring,crash*}.rs` dan `crates/wayland-runner/src/debug.rs` sudah eksis); mematuhi penuh `AGENTS.md` (`#![no_std]` di 4 crate inti, zero `#[allow]`, zero `.unwrap()`/`.expect()`, header copyright resmi, batas `<= 1.000` baris produksi / `<= 1.200` total, nol label historis `wave*`/`dolphin`/`shadow` di `crates/`, lulus Miri pada `portable-executable` & `windows-runtime`).

---

## 1. Tujuan & Latar Belakang (*Intent & Why*)

Seiring cepatnya pengembangan dukungan ZZZ, HSR, dan Wuthering Waves, muncul tiga sumber utang teknis yang memperbesar biaya maintenance:
1. **Kode redundan & sisa lama:**
   - Sebelum mengadopsi strategi Hybrid Open-Source PE DLL (10 PE DLL Kron4ek Wine 10.0 + DXVK + vkd3d-proton), beberapa DLL seperti `msvcp140.dll`, `concrt140.dll`, `comctl32.dll`, `d3d9.dll`, dan `msftedit.dll` dibuatkan ratusan stub no-op (`return 0`) di Rust.
   - Ada pula stub bayangan yang selalu ditimpa (`misc::resolve_dinput8_symbol`), branch tak tercapai di `ntdll/virtual_mem.rs`, file kosong `.json`, path pribadi `/home/budicuy/Faugus/stella-sora/...` di test E2E, serta komentar/identifier sisa label historis `wave*`.
2. **Duplikasi fungsi helper di seluruh crate:**
   - Pembacaan/penulisan string guest Win64 (`read_wide_*`, `ansi_to_wide_nul`, `write_wide_*`, `encode_utf16_nul`, `read_ansi_*`) diulang **35+ kali** di 20+ file.
   - Adapter `impl core::fmt::Write` berbasis `SmallVec<[u8; N]>` ditulis ulang **7 kali** di 6 file.
   - Helper integer little-endian (`read_u16_le`/`read_u32_le`/`read_u64_le`), alignment (`align_up`/`align_up_page`), dan hex formatter ditulis ulang **30 kali** di 18 file.
   - Konstanta `HRESULT` (`S_OK`, `E_NOTIMPL`, `E_INVALIDARG`, dst.) dan `GuidLayout` didefinisikan ulang di berbagai modul.
3. **Boilerplate pengulangan stub & COM:**
   - Setiap stub di `desktop_stubs.rs` (760 baris), `system_stubs.rs` (935), `os_support_net.rs` (364), `stubs_actctx.rs` (733), `user32/stubs.rs` (784), dan `gdi32/stubs.rs` (946) ditulis 2 kali (sekali `define_traced_stub!`, sekali lagi di `match` resolver).
   - `wasapi.rs` (993 baris), `wasapi_services.rs` (877 baris), `audio_render.rs`, `hglobal_stream.rs`, dan `dinput8/device.rs` mengulang **31 fungsi `AddRef`/`Release`/`QueryInterface`** dengan pola identik.

**Tujuan utama Wave 2:**
1. Memangkas seluruh kode mati, redundan, dan stub no-op yang sudah digantikan PE DLL Wine 10.0 / DXVK sesuai daftar yang telah dilaporkan dan disetujui user (**Opsi 1**).
2. Menyatukan seluruh helper yang berulang ke **3 lapis modul reusable** + makro deklaratif stub & COM, memangkas ~2.000–3.000 baris kode duplikat dan sekaligus memusatkan akses pointer memori guest sebagai landasan untuk **Wave 3 (Reduksi `unsafe`)**.

---

## 2. Goals, Non-Goals, & Anti-Goals

### Goals
- **Daftar pangkas eksplisit terverifikasi (§4):** setiap item yang dihapus cocok 1-ke-1 dengan daftar Kategori A + Stub Kosong Kategori B yang telah disetujui user.
- **Klasifikasi `[BUNDLED]` di `inspect`:** `SymbolRegistry::audit_imports` mengenali DLL sidecar yang dibundel (10 Wine 10.0 + DXVK + vkd3d-proton) sebagai `SymbolStatus::Bundled` (`[BUNDLED]`), sehingga penghapusan stub kosong `msvcp140`/`concrt140`/`comctl32`/`d3d9` tidak memicu false-positive `[MISSING]` pada `inspect` maupun test E2E 41 binary HSR.
- **Utilitas Reusable 3-Lapis (§5):**
  1. `windows-runtime::core::{bytes, fmt_buf, com_types}` (`#![no_std]`, 0 `unsafe`, Miri-verified).
  2. `linux-host::win32::guest_mem` (`#![no_std]`) + makro `define_stub_resolver!`.
  3. `wayland-runner::win32::ole::com_base` (`ComHeader` + helper generik `IUnknown`).
- **Higienis `AGENTS.md`:** menghilangkan seluruh label historis `wave*` pada komentar/simbol internal `crates/` dan menghapus path pribadi `/home/budicuy/...` dari test.

### Non-Goals
- **TIDAK memangkas** `ucrtbase.dll`/`msvcrt.dll` di `crates/linux-host/src/win32/msvcrt/` (dibutuhkan oleh game maupun oleh 10 PE DLL Wine 10.0 itu sendiri).
- **TIDAK memangkas** `crates/linux-host/src/win32/msvcrt/vcruntime.rs` (berisi implementasi SEH `__C_specific_handler` nyata + diuji oleh E2E `dinput8_ucrt_and_fallback_after_disk_pass_e2e` tanpa prefix).
- **TIDAK memangkas** `d3dcompiler_47.dll` (belum dibundel) maupun fallback `hid`/`setupapi` di `linux-host` (karena `wayland-runner/src/win32/input_api/{hid,setupapi_hid}` mendelegasikan fallback ke sana).
- **TIDAK** membangun script codegen eksternal untuk `export_tables.rs` atau menambah arsitektur profil game baru (itu lingkup Wave 4).
- **TIDAK** mengubah `static mut` / 213 `transmute` / alokasi hot-path umum di luar konsolidasi helper ini (itu fokus Wave 3).

### Anti-Goals
- Menghapus simbol atau DLL yang masih dipakai runtime atau memicu regresi pada WuWa (DX11/DX12), HSR, ZZZ, atau `dx12_smoke.exe`.
- Memperkenalkan abstraksi generik atau makro yang membutuhkan `#[allow(...)]`, `.unwrap()`, atau merusak keterbacaan error compiler.
- Membiarkan dua implementasi helper yang sama hidup berdampingan ("membuat helper baru tapi lupa memigrasikan pemanggil lama").

---

## 3. Pendekatan yang Dipertimbangkan (*Approaches*)

1. **Pendekatan 1 (Dipilih User): Pemangkasan Opsi 1 + Utilitas 3-Lapis + Makro Deklaratif Stub & COM**
   - Menggabungkan pemangkasan daftar terverifikasi, status `SymbolStatus::Bundled`, konsolidasi 3 lapis utilitas reusable, makro `define_stub_resolver!` (menghilangkan penulisan 2x per stub), dan `com_base` untuk 31 boilerplate `IUnknown`.
   - **Trade-off:** Diff menyentuh ~45–60 file secara mekanis, tetapi memangkas ~2.000–3.000 baris duplikasi dan langsung menyederhanakan Wave 3 (karena akses raw pointer string & COM sudah terpusat).
2. **Pendekatan 2 (Ditolak): Pemangkasan Opsi 1 + Utilitas Helper Saja (Tanpa Makro Stub & COM)**
   - Tidak menyentuh file-file `*_stubs.rs` maupun `wasapi.rs`/`wasapi_services.rs`.
   - **Alasan ditolak:** Membiarkan file terbesar (`wasapi.rs` 993 baris, `system_stubs.rs` 935, `gdi32/stubs.rs` 946) tetap penuh boilerplate berulang.
3. **Pendekatan 3 (Ditolak untuk Wave 2): Utilitas 3-Lapis + Codegen Katalog/Export Table**
   - Menyatukan `export_tables.rs` dan `symbols/catalog_*.rs` lewat generator eksternal.
   - **Alasan ditolak:** Menambah kerumitan tooling build; lebih tepat dievaluasi di Wave 4 (arsitektur multi-game).

---

## 4. Daftar Lengkap Item Pemangkasan (Disetujui User — Opsi 1)

### 4.1 Kategori A — Kode Mati, Sampah Repo, & Sisa Lama
| # | Lokasi | Item yang Dipangkas / Dibersihkan | Alasan & Dampak |
|---|---|---|---|
| A1 | Root repo: `.json`, `scripts/__pycache__/` | Hapus `.json` (0 byte) & `scripts/__pycache__/`; tambah `__pycache__/` & `*.pyc` ke `.gitignore` | Sampah untracked tak terpakai |
| A2 | `crates/linux-host/src/win32/ntdll/virtual_mem.rs:182-188` | Ringkas cabang redundan `if !is_in_guest_arena(...) { return STATUS_CONFLICTING_ADDRESSES; } STATUS_CONFLICTING_ADDRESSES` beserta komentar usangnya menjadi satu `STATUS_CONFLICTING_ADDRESSES` *(keputusan desainer: baris 288–296 `end_u64 > effective_high` **WAJIB dipertahankan** karena itu penegak batas `zero_bits`/`highest_ending_address` aktif, dan `custom_align` tidak diubah)* | Branch benar-benar redundan tanpa perubahan perilaku VM |
| A3 | `crates/linux-host/src/win32/misc/system_stubs.rs:700`, `win32/mod.rs:85`, `kernel32/ext_a.rs:17,559,629` | Hapus stub bayangan 1-simbol `misc::resolve_dinput8_symbol` & registrasinya di `register_core_builtins`; perbarui unit test `ext_a.rs` (`resolved == 79`). **`BUILTIN_DINPUT8_HANDLE` tetap disimpan** di `handles.rs` karena dipakai `wayland-runner::win32::input_api::dinput8` | Selalu ditimpa oleh implementasi asli `wayland-runner`; `e2e_plugins_compat` memakai `dolphin-shadow` |
| A4 | `crates/executable-runner/tests/e2e_runtime_core.rs:153,260-285` | Ganti path hardcoded `/home/budicuy/Faugus/stella-sora/drive_c/windows/system32` dengan lookup `WIN64_DXVK_DIR` atau fallback `<repo>/build/runtime-dlls/dxvk` (skip bersih bila tidak ada), **dan** ubah `dxvk_inspect_reports_zero_non_graphics_missing` agar memverifikasi `0 missing` + 0 `[MISSING]` non-grafis (menggantikan angka hardcoded `199 ready, 1 missing` yang basi terhadap DXVK 3.x & `SymbolStatus::Bundled`) | Portable di semua mesin, bebas path pribadi & angka versi DXVK lama |
| A5 | `crates/wayland-runner/src/backend/wayland/pointer_constraints.rs:749-762` | Pindahkan doc comment `pump_display_step` ke atas fungsinya (bukan di atas `DisplayPumpOps`) | Review item #13 |
| A6 | Seluruh file `.rs` di `crates/` yang memuat komentar, doc comment, nama fungsi/variabel, atau pesan panic/assert dengan label historis `wave*` (termasuk `symbols/{registry,catalog_*,tests}.rs`, `crypt32/`, `advapi32/`, `kernel32/`, `sync/device_namespace.rs`, `wayland-runner/`) | Bersihkan seluruh label historis `wave*` di dalam kode & komentar `crates/` *(keputusan desainer: **dikecualikan** hanya literal path `fixtures/windows-m*/build/wave*.exe` dan literal string output/marker yang sudah terkompilasi di dalam biner fixture `.exe` pra-bangun seperti `"WAVE2A_DXVK_PREP_OK\n"`, `"PASS: wave3a-complete"`..`"PASS: wave5c-complete"`, `"Wave4BProbe"` — sehingga `fixtures/` tidak perlu diedit atau dikompilasi ulang dengan MinGW)* | Mematuhi larangan penamaan historis `AGENTS.md` §10 tanpa menyentuh biner fixture eksternal |

### 4.2 Kategori B — Stub No-Op Overlap Wine 10.0 & DXVK
| # | Lokasi | Item yang Dipangkas | Alasan & Kompensasi |
|---|---|---|---|
| B1 | `crates/linux-host/src/win32/msvcrt/stl_stubs.rs` (282 baris), `msvcrt/mod.rs`, `win32/mod.rs:81-84`, `handles.rs` (`BUILTIN_MSVCP140_HANDLE`, `BUILTIN_CONCRT140_HANDLE`), `msvcrt/tests.rs:222-233` | Hapus seluruh file `stl_stubs.rs` (118 stub `msvcp140.dll` + 6 stub `concrt140.dll` yang semua hanya `return 0`), registrasi `msvcp140{,_1,_2}.dll` & `concrt140.dll`, dan 2 handle slotnya | Disuplai oleh PE DLL Wine 10.0 asli (`msvcp140.dll`, `msvcp140_1.dll`, `msvcp140_2.dll`, `concrt140.dll`) |
| B2 | `crates/windows-runtime/src/symbols/catalog_crt_plugins.rs` (124 entri `msvcp140.dll` & `concrt140.dll`), `catalog_browser_gui.rs` (2 entri: `comctl32.dll!InitCommonControlsEx`, `d3d9.dll!Direct3DCreate9Ex`), `registry.rs`, `symbols/tests.rs:489,500-501,539,544`, `core/diagnostics.rs:203-207` | Hapus 126 entri stub kosong tersebut dari katalog; tambah `SymbolStatus::Bundled` + `bundled_count` (§5.1) untuk daftar DLL sidecar resmi; perbarui angka total simbol di `symbols/tests.rs` (`1249 → 1125`, `1819 → 1693`) & pindahkan asersi DLL yang dipangkas ke `SymbolStatus::Bundled`, serta tambahkan `bundled_count: 0` pada literal `ImportAuditReport` di `diagnostics.rs:203` | `inspect` melaporkan `[BUNDLED]` alih-alih `[MISSING]`, menjaga E2E 41 binary HSR & seluruh unit test tetap hijau |
| B3 | `crates/linux-host/src/win32/misc/desktop_stubs.rs` (`comctl32_*`, `d3d9_*`, `resolve_comctl32_symbol`, `resolve_d3d9_symbol`), `win32/mod.rs:91,95,112`, `handles.rs` (`BUILTIN_COMCTL32_HANDLE`, `BUILTIN_D3D9_HANDLE`, `BUILTIN_MSFTEDIT_HANDLE`), `misc/tests.rs:17-20,71,75,95,212-223` | Hapus fallback stub kosong `comctl32.dll`, `d3d9.dll`, dan registrasi kosong `msftedit.dll`; perbarui `misc/tests.rs` (`named_count: 82 → 80` dan hapus asersi `comctl32_*`/`d3d9_*` & `d3d9_builtin_uses_fallback_after_disk_priority` yang usang) | Disuplai oleh Wine 10.0 (`comctl32.dll`, `msftedit.dll`) dan DXVK (`d3d9.dll`) |

**Catatan Kritis Slot Handle & Pemetaan Stub PE64 (`handles.rs:312-337, 366-429`):** Slot `0x32` (`dwrite`) dan slot seluruh modul tersisa tetap mempertahankan nomor uniknya, **tetapi wajib memisahkan ukuran `BUILTIN_PE_STUBS` dari `ALL_BUILTIN_HANDLES.len()`** (misalnya dengan `const BUILTIN_MAX_SLOT_INDEX: usize = 0x59;` untuk indeks sparse, atau pencarian indeks kompak di `ALL_BUILTIN_HANDLES`)! Bila `BUILTIN_SLOT_COUNT` dibiarkan `ALL_BUILTIN_HANDLES.len()` (`89 → 84`), slot `0x55..=0x59` (`ndis.sys`, `hidparse.sys`, `d3dcompiler_47.dll`, `mfreadwrite.dll`, `tdh.dll`) akan memiliki `idx >= 84` dan gagal dipetakan ke stub PE64 4 KiB. Perbarui pula unit test `handles.rs:366-429` dari `89` menjadi `84` dengan cek keunikan dalam rentang (bukan asumsi kontigu tanpa celah).

---

## 5. Arsitektur Utilitas Reusable 3-Lapis & Makro Deklaratif

### 5.1 Lapis 1 — `crates/windows-runtime/src/core/` (`#![no_std]`, 0 `unsafe`, Miri-Verified)

1. **`core/bytes.rs` (Baru):**
   - Reader & writer little-endian berbasis slice (`TryFrom` / `from_le_bytes`, tanpa cast pemotong):
     - `read_u16_le(data: &[u8], off: usize) -> Option<u16>`
     - `read_u32_le(data: &[u8], off: usize) -> Option<u32>`
     - `read_u64_le(data: &[u8], off: usize) -> Option<u64>`
     - `read_i32_le(data: &[u8], off: usize) -> Option<i32>`
     - `write_u16_le`, `write_u32_le`, `write_u64_le`
   - Alignment checked:
     - `align_up_usize(val: usize, align: usize) -> Option<usize>`
     - `align_up_u64(val: u64, align: u64) -> Option<u64>`
     - `align_down_u64(val: u64, align: u64) -> Option<u64>`
     - `align_up_page_nonzero(size: usize) -> Option<NonZeroUsize>` (4096-byte page)
   - Hex formatting & parsing tanpa alokasi:
     - `push_hex_u64(out: &mut [u8], pos: &mut usize, val: u64)`
     - `push_hex_u64_fixed16(out: &mut [u8], pos: &mut usize, val: u64)`
     - `parse_hex_u64(bytes: &[u8]) -> Option<u64>`
   - **Migrasi pemanggil:** menggantikan duplikasi di `windows-runtime/src/{core/pe_synth,core/virtual_memory,net_crypto/digest}.rs`, `linux-host/src/{platform/allocator,platform/trap_thunk,platform/nt_syscall_trap,runtime/guest_va,runtime/process_heap,runtime/thread/manager,ipc/namespace,win32/misc/os_support,win32/kernel32/{common,memory},win32/ntdll/virtual_mem,debug/crash*,debug/call_ring}.rs`, dan `wayland-runner/src/backend/process/exe_icon.rs`. *(Catatan: `portable-executable` tidak bergantung pada `windows-runtime` agar graf dependensi tetap asiklik, sehingga `portable-executable/src/reader.rs` tetap mandiri.)*

2. **`core/fmt_buf.rs` (Baru):**
   - `pub struct StackBytes<const N: usize> { bytes: SmallVec<[u8; N]> }` dengan `new()`, `as_bytes()`, `as_slice()`, `clear()`, `len()`, `is_empty()`, dan `impl<const N: usize> core::fmt::Write for StackBytes<N>`.
   - Type alias ergonomis: `pub type StackLineBuf = StackBytes<256>;`.
   - Ekspor ulang `pub use windows_runtime::core::fmt_buf::{StackBytes, StackLineBuf};` dari `crates/linux-host/src/lib.rs` agar `executable-runner` dapat langsung menggantikan `ErrorWriter` tanpa menambah dependency crate baru di `executable-runner/Cargo.toml`.
   - **Migrasi pemanggil:** menggantikan **7 struct identik**: `StackWriter` (`runtime/state.rs` / `debug/`), `StackFmtBuf` (`kernel32/common.rs`), `ReportBuffer` (`runtime/image_loader.rs`), `StubLineBuf` (`debug/stub_log.rs`), `FmtBytes` (`msvcrt/string_math.rs`), `FmtBuf` & `StackSmallBuf` (`ws2_32/dns.rs`), dan `ErrorWriter` (`executable-runner/src/main.rs`).

3. **`core/com_types.rs` (Baru — atau di `core/nt_types.rs` bila tetap <= 600 baris):**
   - `#[repr(C)] pub struct GuidLayout { pub data1: u32, pub data2: u16, pub data3: u16, pub data4: [u8; 8] }` lengkap dengan `const _: () = assert!(size_of::<GuidLayout>() == 16)` dan helper `eq_bytes(&self, other: &[u8; 16]) -> bool`.
   - Konstanta `HRESULT` standar: `S_OK`, `S_FALSE`, `E_NOTIMPL`, `E_NOINTERFACE`, `E_POINTER`, `E_INVALIDARG`, `E_OUTOFMEMORY`, `E_FAIL`, `CLASS_E_CLASSNOTAVAILABLE`, `CO_E_NOTINITIALIZED`.
   - **Migrasi pemanggil:** menghapus definisi duplikat di `linux-host/src/win32/{misc/desktop_stubs,dwrite/*}` dan `wayland-runner/src/win32/{ole/*,input_api/*}`.

4. **`symbols/` — Dukungan `SymbolStatus::Bundled`:**
   - Daftar konstan `BUNDLED_SIDECAR_DLLS: &[&str]` di `windows-runtime/src/symbols/types.rs` berisi 16 DLL sidecar resmi (lowercase):
     - Wine 10.0 (10): `vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`, `msvcp140_1.dll`, `msvcp140_2.dll`, `concrt140.dll`, `xaudio2_9.dll`, `comctl32.dll`, `riched20.dll`, `msftedit.dll`.
     - DXVK (4): `d3d9.dll`, `d3d10core.dll`, `d3d11.dll`, `dxgi.dll`.
     - vkd3d-proton (2): `d3d12.dll`, `d3d12core.dll`.
   - Di `SymbolRegistry::audit_imports`: cek native `Ready(id)` lebih dulu → bila tidak ada di katalog native dan `is_bundled_sidecar_dll(canonical_lib)` → `SymbolStatus::Bundled` → selain itu `SymbolStatus::Missing`.
   - `ImportAuditReport` menambah `pub bundled_count: usize`, dan `format_inspect_report` mencetak `[BUNDLED]` serta memperbarui baris `Summary:` hanya bila `bundled_count > 0` (`Summary: R ready, B bundled, M missing`) atau tetap `Summary: R ready, M missing` saat `bundled_count == 0` agar seluruh test `inspect` lama tetap cocok 100%!

### 5.2 Lapis 2 — `crates/linux-host/src/win32/guest_mem.rs` & Makro `define_stub_resolver!` (`#![no_std]`)

1. **`win32/guest_mem.rs` (Baru — diekspor publik untuk dipakai `linux-host` DAN `wayland-runner`):**
   - Menyatukan **35+ helper string guest duplikat** ke satu modul teraudit dengan kontrak `# Safety` jelas dan batas maksimum `MAX_GUEST_CSTR_LEN` (mencegah loop tak berujung pada memori rusak):
     - `unsafe fn read_ansi_bytes<'a>(ptr: *const u8, max_len: usize) -> Option<&'a [u8]>`
     - `unsafe fn read_ansi_str<'a>(ptr: *const u8, max_len: usize) -> Option<&'a str>`
     - `unsafe fn read_wide_units(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u16; 260]>>` *(memakai `read_unaligned` per unit agar 100% bebas UB pada pointer UTF-16 Win64 tidak ter-align)*
     - `unsafe fn read_wide_utf8(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u8; 256]>>`
     - `unsafe fn read_wide_slice_utf8(ptr: *const u16, unit_len: usize) -> Option<SmallVec<[u8; 256]>>`
     - `unsafe fn read_unicode_string_utf8(ustr_ptr: *const u8) -> Option<SmallVec<[u8; 256]>>`
     - `fn encode_utf16_nul(utf8: &[u8]) -> SmallVec<[u16; 260]>`
     - `unsafe fn ansi_to_wide_nul(ptr: *const u8) -> Option<SmallVec<[u16; 260]>>`
     - `unsafe fn write_wide_from_utf8(dst: *mut u16, cap_units: usize, src: &[u8]) -> usize` (menulis UTF-16LE + NUL bila `cap_units > 0`, mengembalikan jumlah unit yang dibutuhkan/ditulis)
     - `unsafe fn write_out_u32(ptr: *mut u32, val: u32)` & `unsafe fn write_out_u64(ptr: *mut u64, val: u64)` (null-safe helper untuk out-pointer Win32 umum)
     - `pub fn fn_addr_to_va(addr: usize) -> Option<VirtualAddress>`
   - **Migrasi penuh:** seluruh 20+ file di `linux-host` (`dwrite/factory.rs`, `dwrite/glyph_run.rs`, `msvcrt/convert_locale.rs`, `msvcrt/ucrt_wine_compat.rs`, `crypt32/{provider,wintrust}.rs`, `advapi32/{registry_store,scm,security_etw}.rs`, `ntdll/registry.rs`, `kernel32/{common,compat_ext,ext_a,ext_types,file_ops,resources}.rs`, `ntoskrnl/mod.rs`, `misc/os_support.rs`) dan `wayland-runner` (`winhttp/transport.rs`, `user32/{stubs,compat_ext,clipboard_timer}.rs`, `gdiplus/mod.rs`, `input_api/hid/mod.rs`) bermigrasi ke `guest_mem` dan menghapus fungsi lokal duplikatnya.

2. **Makro Deklaratif `define_stub_resolver!` (di `crates/linux-host/src/debug/stub_log.rs` hasil Wave 1, diekspor di root `linux_host`):**
   - Menghilangkan penulisan ganda (definisi stub + `match` resolver) dengan satu deklarasi per DLL/tabel stub, mengekspansi ke `$crate::debug::stub_log::*`:
     ```rust
     define_stub_resolver! {
         pub fn resolve_winspool_symbol for "winspool.drv" {
             custom {
                 "OpenPrinterW" => winspool_open_printer_w,
             }
             traced {
                 "ClosePrinter" => winspool_close_printer => StubReturnKind::One,
                 "DocumentPropertiesW" => winspool_doc_props_w => StubReturnKind::Raw(u64::MAX),
             }
         }
     }
     ```
   - Mendukung seluruh 3 bentuk signature resolver pada 6 file target (atau menyeragamkan ext resolver `user32`/`gdi32` ke `Option<VirtualAddress>`):
     1. `(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>` (`desktop_stubs.rs`, `system_stubs.rs` utama, `os_support_net.rs` utama)
     2. `(name: &str) -> Option<VirtualAddress>` (`kernel32/stubs_actctx.rs:573`, `system_stubs.rs:816-928`, `os_support_net.rs:352`)
     3. `(name: &str) -> Option<usize>` (`wayland-runner/src/win32/user32/stubs.rs:655`, `gdi32/stubs.rs:839`)
   - Mendukung blok `custom`, `traced`, dan `ordinal { 14 => ... }`.
   - **Migrasi pemanggil:** `misc/desktop_stubs.rs`, `misc/system_stubs.rs`, `misc/os_support_net.rs`, `kernel32/stubs_actctx.rs`, `wayland-runner/src/win32/user32/stubs.rs`, `wayland-runner/src/win32/gdi32/stubs.rs`.

### 5.3 Lapis 3 — `crates/wayland-runner/src/win32/ole/com_base.rs` (Baru)
- Menyediakan fondasi COM tunggal bebas duplikasi untuk `ole/` (`wasapi.rs`, `wasapi_services.rs`, `audio_render.rs`, `hglobal_stream.rs`) dan `input_api/dinput8/{mod.rs, device.rs}` (termasuk `DirectInput8Obj` di `dinput8/mod.rs:418-462`):
  - `#[repr(C)] pub struct ComHeader<V: 'static> { pub vtbl: &'static V, pub refcount: AtomicU32 }` (menjamin offset 0 = pointer vtable, offset 8 = `refcount` untuk seluruh objek COM).
  - Trait `pub trait ComObject: Sized` dengan helper:
    - `pub unsafe fn com_add_ref<T: ComObject>(this: *mut T) -> u32`
    - `pub unsafe fn com_release<T: ComObject>(this: *mut T) -> u32` (memakai `fetch_sub(1, AcqRel)` + `fence(Acquire)` + `drop(Box::from_raw(this))` tepat sekali saat mencapai 0 — sekaligus menghilangkan potensi bug ordering di puluhan implementasi manual!).
    - `pub unsafe fn com_query_interface<T: ComObject>(this: *mut T, riid: *const GuidLayout, ppv: *mut *mut c_void, supported_iids: &[GuidLayout]) -> u32`
  - **Kewajiban Soundness & Anti-Leak saat Migrasi (KRITIS):**
    1. **4 objek dengan cleanup khusus di `Release` wajib memindahkan cleanup ke `impl Drop` SEBELUM mengadopsi `com_release`:** `DirectInputDevice8Obj` (`dinput8/device.rs:65-67`, `release_exclusive_if_mouse()`), `AudioClockObj` (`wasapi_services.rs:140-143`, `ac_release(parent)`), `AudioRenderClientObj` (`audio_render.rs:328-331`, `ac_release(parent)`), dan `HGlobalStream` (`hglobal_stream.rs:122-125`, pembebasan `hglobal` bila `delete_on_release`).
    2. **2 objek dual-interface bersub-vtable tertanam (`AudioClockObj.clock2_vtbl` di `wasapi_services.rs:111,200-224` & `MmDeviceObj.endpoint_vtbl` di `wasapi.rs:724-755,779`):** `clock_qi` dan `dev_qi` **tidak** memakai `com_query_interface` pointer-tunggal (tetap mengembalikan pointer field interior sub-vtable), dan thunk sub-objek (`clock2_*`, `ep_*`) **wajib tetap mendelegasikan via `offset_of!` ke objek induk** — DILARANG memanggil `com_release` pada pointer interior sub-objek (UB / korupsi heap!). Perbarui juga komentar offset inline setelah `ComHeader<V>` menempati offset `0..16`.
  - Makro tipis `define_com_iunknown!(fn_qi, fn_add_ref, fn_release, ObjType, &[IID_...])` (untuk objek single-interface) yang membangkitkan 3 fungsi `extern "win64"` dalam 1 baris.
  - **Dampak:** Menggantikan ~30+ fungsi `AddRef`/`Release`/`QueryInterface` duplikat, memangkas ~350–500 baris di `wasapi.rs` dan `wasapi_services.rs` (membawa keduanya nyaman di bawah batas soft target ~600–700 baris!), serta memusatkan `Box::from_raw` COM di satu titik teraudit.
- Sinkronisasi dokumentasi: perbarui `AGENTS.md` §10 untuk mencantumkan `linux-host/src/win32/guest_mem.rs`.

---

## 6. Strategi Pengujian & Verifikasi (TDD + Gate `AGENTS.md`)

1. **Unit Tests (TDD RED → GREEN) per Lapis:**
   - **`windows-runtime` (WAJIB lulus `cargo +nightly miri test`):**
     - `bytes_le_readers_handle_happy_boundary_and_truncated_input` (happy, batas tepat akhir slice, overflow offset, slice pendek).
     - `bytes_align_and_hex_handle_zero_power_of_two_and_overflow`.
     - `fmt_buf_stack_bytes_handles_inline_and_heap_spill`.
     - `symbols_audit_classifies_bundled_sidecar_dlls_without_missing` (uji `msvcp140.dll`, `concrt140.dll`, `comctl32.dll`, `d3d9.dll`, `xaudio2_9.dll` → `SymbolStatus::Bundled`, sementara `vcruntime140.dll` → `Ready` dan DLL asing → `Missing`).
   - **`linux-host`:**
     - `guest_mem_wide_and_ansi_handle_valid_empty_null_max_len_and_unpaired_surrogate`.
     - `guest_mem_write_wide_handles_zero_cap_exact_fit_and_truncation_with_nul`.
     - `define_stub_resolver_dispatches_custom_traced_and_unknown_symbols`.
     - Uji keunikan `ALL_BUILTIN_HANDLES` & tidak adanya registrasi `msvcp140`/`concrt140`/`comctl32`/`d3d9`/`msftedit` pada `register_core_builtins`.
   - **`wayland-runner`:**
     - `com_base_add_ref_release_and_query_interface_manage_lifetime_safely` (verifikasi `AddRef`/`Release` mencapai 0 memanggil `Drop` tepat 1x, `QueryInterface` dengan `null` `ppv`/`riid` → `E_POINTER`/`E_INVALIDARG`, IID cocok vs tidak cocok → `S_OK`/`E_NOINTERFACE`).
2. **Audit Kebersihan & Ukuran File:**
   - Pastikan seluruh 5 crate lulus `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings, 0 `#[allow]`, 0 `.unwrap()`/`.expect()`).
   - Pastikan 0 kemunculan `/home/budicuy/` dan 0 label historis `wave*` di seluruh `crates/` (kecuali literal path & string output marker yang tertanam di biner pra-bangun `fixtures/windows-m*/build/wave*.exe`).
   - Pastikan `wasapi.rs`, `wasapi_services.rs`, `desktop_stubs.rs`, `system_stubs.rs`, `gdi32/stubs.rs`, `user32/stubs.rs` menyusut signifikan dan **0 file yang disentuh Wave 2** melebihi hard cap 1.000 baris produksi *(file pra-eksis >1.000 baris produksi `ws2_32/mod.rs`, `pointer_constraints.rs`, dan `export_tables.rs` dipecah di Wave 4)*.
3. **Verifikasi E2E & Live Game:**
   - Seluruh test workspace lulus (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner` termasuk `inspect_all_35_non_cef_plugins_and_main_exe_has_zero_os_missing` & `cef_modules_and_ordinals_pass_e2e`, `wayland-runner -- --test-threads=1`).
   - Miri PASS penuh pada `portable-executable` & `windows-runtime`.
   - Smoke test live: `dx12_smoke.exe`, WuWa DX11/DX12, HSR, ZZZ tetap berjalan normal tanpa regresi audio (WASAPI), input (DirectInput8), maupun loading PE DLL Wine 10.0.

---

## 7. Keputusan yang Ditinggalkan ke Builder (Implementer)
- Urutan migrasi file pemanggil ke `core::bytes`, `StackBytes`, `guest_mem`, `define_stub_resolver!`, dan `com_base` (disarankan per-lapis dengan commit terpisah agar mudah diverifikasi).
- Penentuan batas `max_len`/`max_units` default konstan (mis. `4096` atau `32768`) di helper `guest_mem` yang sesuai batas `MAX_PATH`/`UNICODE_STRING` Win32 (32.767 karakter untuk path panjang).
- Apakah `dwrite` COM object ikut mengadopsi `ComHeader` atau dibiarkan memakai struktur `no_std` sendiri (karena `dwrite` berada di `linux-host` `#![no_std]` sedangkan `com_base` berada di `wayland-runner` `std`).
