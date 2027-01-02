# Wave 2: Pemangkasan Kode Redundan & Konsolidasi Helper Reusable — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Memangkas seluruh kode mati, redundan, dan stub no-op yang sudah disuplai PE DLL Wine 10.0 / DXVK (Opsi 1), menambahkan klasifikasi `SymbolStatus::Bundled` pada `inspect`, mengonsolidasikan helper berulang ke 3 lapis utilitas reusable + makro deklaratif `define_stub_resolver!` & `define_com_iunknown!`, serta membersihkan seluruh label historis `wave*` dan path lokal pribadi di `crates/`.

**Architecture:** Implementasi berjalan bottom-up mengikuti graf dependensi 5 crate yang asiklik: (1) fondasi `#![no_std]` 0-`unsafe` Miri-verified di `windows-runtime::core::{bytes, fmt_buf, com_types}` dan `SymbolStatus::Bundled`; (2) pemangkasan kode mati/stub no-op (Kategori A & B) dan pemetaan slot handle sparse yang aman di `handles.rs`; (3) konsolidasi string guest `linux-host::win32::guest_mem` dan makro deklaratif `define_stub_resolver!`; (4) fondasi COM `wayland-runner::win32::ole::com_base` dengan migrasi cleanup khusus ke `impl Drop` serta pelestarian `offset_of!` sub-vtable ganda; lalu (5) higienis label `wave*` dan gerbang verifikasi penuh workspace + live smoke.

**Tech Stack:** Rust 2024 (`#![no_std]` pada 4 crate inti + `std` di `wayland-runner`), `smallvec`, `portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `wayland-runner`, `cargo clippy`, `cargo +nightly miri test`, `mold`.

**Spec:** `docs/superpowers/specs/2027-01-02-pruning-reusable-helpers-design.md`

**Working Branch / Worktree:** `.worktrees/wave-2` (`feat/wave-2-pruning-reusable-helpers`, dicabangkan dari `feat/wave-1-debug-opt-in @ 03e42c2`).

## Global Constraints

- Header wajib baris 1 pada setiap file `.rs`: `// Copyright (c) budicuy by dolphin developer 2026`.
- Lint ketat tanpa pengecualian: zero `#[allow(...)]`, zero `#![allow(...)]`, zero `.unwrap()`, zero `.expect()`, `warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`.
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib `#![no_std]` pada target non-test; `portable-executable` tidak boleh bergantung pada `windows-runtime` (graf asiklik).
- `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test` (0 UB, 0 kebocoran memori, 0 pelanggaran strict provenance).
- Setiap item publik & fungsi internal non-trivial memiliki doc comment ala Linux kernel-doc (`/// nama - Ringkasan.`, `# Parameters`, `# Returns`, `# Context`); setiap blok `unsafe` memiliki komentar `// SAFETY:` konkret.
- Batas ukuran file: soft target `<= 600` baris, hard cap `<= 1.000` baris produksi non-test dan `<= 1.200` total untuk semua file yang disentuh Wave 2.
- Dilarang memangkas `ucrtbase.dll`/`msvcrt.dll`, `vcruntime.rs`, `d3dcompiler_47.dll`, `hid`/`setupapi` fallback di `linux-host`, atau `BUILTIN_DINPUT8_HANDLE` di `handles.rs`.
- Dilarang memunculkan label `wave*`, `dolphin`, `shadow` (kecuali pengecualian resmi `AGENTS.md` §2 & §10, literal path `fixtures/windows-m*/build/wave*.exe`, dan marker stdout pra-bangun di biner fixture `.exe`) serta path `/home/budicuy/` di dalam `crates/`.
- Prefix nyata `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` dan shader cache GPU dilarang dihapus; uji live memakai prefix `/tmp/...` baru dan menyertakan `DXVK_HUD` pada uji DX11.

## Review Focus

1. **Indeksasi sparse `BUILTIN_PE_STUBS` pasca penghapusan 5 slot handle (`handles.rs`):** Penghapusan 5 handle menurunkan `ALL_BUILTIN_HANDLES.len()` dari `89` ke `84` sementara slot `0x55..=0x59` (`ndis.sys`, `hidparse.sys`, `d3dcompiler_47.dll`, `mfreadwrite.dll`, `tdh.dll`) tetap bernilai raw hingga `0x59`; indeksasi naif `idx >= ALL_BUILTIN_HANDLES.len()` diam-diam merusak pemetaan header PE64 4 KiB bagi 5 modul terakhir tersebut — **dipaku di Task 3**.
2. **Interior sub-vtable COM ganda (`MmDeviceObj.endpoint_vtbl`, `AudioClockObj.clock2_vtbl`) & 4 cleanup `impl Drop` (`com_base.rs`):** Menyisipkan `ComHeader<V>` (16 byte) menggeser offset field sub-vtable dari `8` ke `16`, dan pemanggilan `com_release` pada pointer interior atau lupa memindahkan cleanup ke `impl Drop` sebelum mengganti `Release` menyebabkan heap corruption / kebocoran `AudioClientObj` / mouse lock / `HGLOBAL` — **dipaku di Task 7**.
3. **Pointer UTF-16 tak ter-align & string guest tanpa NUL terminator (`guest_mem.rs`):** Buffer guest Win64 pada offset ganjil atau string rusak tanpa NUL memicu UB alignment atau pembacaan tak terbatas bila tidak memakai `read_unaligned` dan batas `max_units`/`max_len` — **dipaku di Task 5**.
4. **Prioritas `SymbolStatus::Ready` atas `Bundled` & kompatibilitas format `Summary:` (`symbols` & `diagnostics`):** `vcruntime140.dll` ada di daftar sidecar Wine 10.0 sekaligus memiliki simbol native di katalog (`__C_specific_handler`, `memcpy`); audit wajib mengutamakan `Ready` sebelum `Bundled`, dan `format_inspect_report` wajib mempertahankan format `Summary: R ready, M missing` saat `bundled_count == 0` agar test `inspect` lama tetap cocok — **dipaku di Task 2**.
5. **Alignment `0`, bukan pangkat 2, dan overflow `u64::MAX`/`usize::MAX` (`core::bytes`):** Pemanggil `align_up_*` dengan `align == 0`, `align == 3`, atau `val` mendekati `MAX` tidak boleh panic atau wrap-around ke `0` — **dipaku di Task 1 (Miri)**.

---

### File Structure Map

| File | Action | Responsibility |
|---|---|---|
| `crates/windows-runtime/src/core/bytes.rs` | Create | Reader/writer LE slice, checked align, no-alloc hex format/parse (`no_std`, 0 `unsafe`) |
| `crates/windows-runtime/src/core/fmt_buf.rs` | Create | `StackBytes<N>` & `StackLineBuf` (`impl core::fmt::Write`, `no_std`, 0 `unsafe`) |
| `crates/windows-runtime/src/core/com_types.rs` | Create | `GuidLayout` (16B) + konstanta `HRESULT` standar (`no_std`, 0 `unsafe`) |
| `crates/windows-runtime/src/core/mod.rs` | Modify | Ekspor `bytes`, `fmt_buf`, `com_types` |
| `crates/windows-runtime/src/symbols/{types.rs, registry.rs, catalog_crt_plugins.rs, catalog_browser_gui.rs, tests.rs}` | Modify | Tambah `BUNDLED_SIDECAR_DLLS`, `SymbolStatus::Bundled`, `bundled_count`; pangkas 126 entri stub kosong |
| `crates/windows-runtime/src/core/diagnostics.rs` | Modify | Cetak `[BUNDLED]` dan `Summary:` kondisional pada `format_inspect_report` |
| `crates/linux-host/src/win32/msvcrt/stl_stubs.rs` | Delete | Hapus 124 stub no-op `msvcp140.dll`/`concrt140.dll` |
| `crates/linux-host/src/win32/{handles.rs, mod.rs, msvcrt/mod.rs, msvcrt/tests.rs, misc/desktop_stubs.rs, misc/system_stubs.rs, misc/tests.rs, ntdll/virtual_mem.rs, kernel32/ext_a.rs}` | Modify | Hapus registrasi & 5 handle slot stub kosong + `resolve_dinput8_symbol`; pemetaan PE64 stub kompak; ringkas branch redundan `virtual_mem.rs:182-188` |
| `crates/linux-host/src/win32/guest_mem.rs` | Create | Helper string & out-pointer guest Win64 teraudit (`unaligned`-safe, bounded) |
| `crates/linux-host/src/debug/stub_log.rs` | Modify | Ubah `$sym` di `define_traced_stub!` ke `expr` + tambah makro `define_stub_resolver!` |
| `crates/linux-host/src/lib.rs` | Modify | Re-export `StackBytes`, `StackLineBuf` untuk `executable-runner` |
| `crates/wayland-runner/src/win32/ole/com_base.rs` | Create | `ComHeader<V>`, `ComObject`, `com_add_ref`/`com_release`/`com_query_interface`, `define_com_iunknown!` |
| `crates/wayland-runner/src/win32/{ole/{wasapi.rs, wasapi_services.rs, audio_render.rs, hglobal_stream.rs, tests.rs}, input_api/dinput8/{mod.rs, device.rs}}` | Modify | Migrasi ke `com_base` + 4 `impl Drop` + pelestarian `offset_of!` sub-vtable ganda |
| `crates/wayland-runner/src/backend/wayland/pointer_constraints.rs` | Modify | Pindahkan doc comment `pump_display_step` ke atas fungsinya |
| `crates/executable-runner/tests/e2e_runtime_core.rs` | Modify | Hapus path `/home/budicuy/Faugus/...`, perbarui asersi `dxvk_inspect_reports_zero_non_graphics_missing` |
| `.gitignore`, `AGENTS.md` | Modify | Tambah `__pycache__/` & `*.pyc`; cantumkan `guest_mem.rs` di `AGENTS.md` §10 |

---

### Task 1: Lapis 1a — `windows-runtime::core::{bytes, fmt_buf, com_types}` (`no_std`, 0 `unsafe`, Miri)

**Files:**
- Create: `crates/windows-runtime/src/core/bytes.rs`
- Create: `crates/windows-runtime/src/core/fmt_buf.rs`
- Create: `crates/windows-runtime/src/core/com_types.rs`
- Modify: `crates/windows-runtime/src/core/mod.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `core::fmt::Write`, `core::num::NonZeroUsize`, `smallvec::SmallVec`
- Produces:
  - `windows_runtime::core::bytes`:
    - `pub fn read_u16_le(data: &[u8], off: usize) -> Option<u16>`
    - `pub fn read_u32_le(data: &[u8], off: usize) -> Option<u32>`
    - `pub fn read_u64_le(data: &[u8], off: usize) -> Option<u64>`
    - `pub fn read_i32_le(data: &[u8], off: usize) -> Option<i32>`
    - `pub fn write_u16_le(data: &mut [u8], off: usize, val: u16) -> Option<()>`
    - `pub fn write_u32_le(data: &mut [u8], off: usize, val: u32) -> Option<()>`
    - `pub fn write_u64_le(data: &mut [u8], off: usize, val: u64) -> Option<()>`
    - `pub fn align_up_usize(val: usize, align: usize) -> Option<usize>`
    - `pub fn align_up_u64(val: u64, align: u64) -> Option<u64>`
    - `pub fn align_down_u64(val: u64, align: u64) -> Option<u64>`
    - `pub fn align_up_page_nonzero(size: usize) -> Option<NonZeroUsize>`
    - `pub fn push_hex_u64(out: &mut [u8], pos: &mut usize, val: u64)`
    - `pub fn push_hex_u64_fixed16(out: &mut [u8], pos: &mut usize, val: u64)`
    - `pub fn parse_hex_u64(bytes: &[u8]) -> Option<u64>`
  - `windows_runtime::core::fmt_buf`:
    - `pub struct StackBytes<const N: usize>` (`new`, `as_bytes`, `as_slice`, `clear`, `len`, `is_empty`, `impl core::fmt::Write`)
    - `pub type StackLineBuf = StackBytes<256>`
  - `windows_runtime::core::com_types`:
    - `#[repr(C)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct GuidLayout { pub data1: u32, pub data2: u16, pub data3: u16, pub data4: [u8; 8] }` (`from_bytes`, `to_bytes`, `eq_bytes`)
    - `pub const S_OK: u32 = 0x0000_0000;`
    - `pub const S_FALSE: u32 = 0x0000_0001;`
    - `pub const E_NOTIMPL: u32 = 0x8000_4001;`
    - `pub const E_NOINTERFACE: u32 = 0x8000_4002;`
    - `pub const E_POINTER: u32 = 0x8000_4003;`
    - `pub const E_FAIL: u32 = 0x8000_4005;`
    - `pub const E_OUTOFMEMORY: u32 = 0x8007_000E;`
    - `pub const E_INVALIDARG: u32 = 0x8007_0057;`
    - `pub const CLASS_E_CLASSNOTAVAILABLE: u32 = 0x8004_0111;`
    - `pub const CO_E_NOTINITIALIZED: u32 = 0x8004_01F0;`
    - `pub const IID_IUNKNOWN: GuidLayout`
  - `linux_host`: `pub use windows_runtime::core::fmt_buf::{StackBytes, StackLineBuf};`

- [ ] **Step 1: Tulis unit test gagal (RED) di `bytes.rs`, `fmt_buf.rs`, dan `com_types.rs` lalu daftarkan modul di `core/mod.rs`**

Buat kerangka minimal 3 file (hanya deklarasi `#[cfg(test)] mod tests` dengan test) dan deklarasi `pub mod bytes; pub mod com_types; pub mod fmt_buf;` di `crates/windows-runtime/src/core/mod.rs`:

```rust
// crates/windows-runtime/src/core/bytes.rs (#[cfg(test)])
#[test]
fn bytes_le_readers_and_writers_handle_happy_boundary_and_truncated_input() {
    let mut buf = [0u8; 8];
    assert_eq!(write_u16_le(&mut buf, 0, 0x1234), Some(()));
    assert_eq!(write_u32_le(&mut buf, 2, 0x89AB_CDEF), Some(()));
    assert_eq!(read_u16_le(&buf, 0), Some(0x1234));
    assert_eq!(read_u32_le(&buf, 2), Some(0x89AB_CDEF));
    assert_eq!(read_i32_le(&(-42i32).to_le_bytes(), 0), Some(-42));
    assert_eq!(write_u64_le(&mut buf, 0, 0x0102_0304_0506_0708), Some(()));
    assert_eq!(read_u64_le(&buf, 0), Some(0x0102_0304_0506_0708));
    // Boundary & truncated / offset overflow
    assert_eq!(read_u16_le(&buf, 7), None);
    assert_eq!(read_u32_le(&buf, 5), None);
    assert_eq!(read_u64_le(&buf, 1), None);
    assert_eq!(read_u32_le(&buf, usize::MAX), None);
    assert_eq!(write_u64_le(&mut buf, 1, 0), None);
}

#[test]
fn bytes_align_and_hex_handle_zero_non_pow2_and_overflow() {
    // Review Focus #5: zero, non-power-of-two, dan overflow
    assert_eq!(align_up_usize(0, 4096), Some(0));
    assert_eq!(align_up_usize(1, 4096), Some(4096));
    assert_eq!(align_up_usize(16, 0), None);
    assert_eq!(align_up_usize(16, 3), None);
    assert_eq!(align_up_usize(usize::MAX, 16), None);
    assert_eq!(align_up_u64(0x1001, 0x1000), Some(0x2000));
    assert_eq!(align_up_u64(u64::MAX, 4096), None);
    assert_eq!(align_up_u64(8, 6), None);
    assert_eq!(align_down_u64(0x1FFF, 0x1000), Some(0x1000));
    assert_eq!(align_down_u64(0x1FFF, 0), None);
    assert_eq!(align_down_u64(0x1FFF, 3), None);
    assert_eq!(align_up_page_nonzero(0).map(NonZeroUsize::get), Some(4096));
    assert_eq!(align_up_page_nonzero(4097).map(NonZeroUsize::get), Some(8192));
    assert_eq!(align_up_page_nonzero(usize::MAX), None);

    let mut out = [0u8; 20];
    let mut pos = 0usize;
    push_hex_u64(&mut out, &mut pos, 0x1A0F);
    assert_eq!(&out[..pos], b"1a0f");
    pos = 0;
    push_hex_u64(&mut out, &mut pos, 0);
    assert_eq!(&out[..pos], b"0");
    pos = 0;
    push_hex_u64_fixed16(&mut out, &mut pos, 0xBEEF);
    assert_eq!(&out[..pos], b"000000000000beef");
    // Truncated output buffer must never panic
    let mut tiny = [0u8; 2];
    pos = 0;
    push_hex_u64_fixed16(&mut tiny, &mut pos, 0xDEAD_BEEF);
    assert_eq!(pos, 2);

    assert_eq!(parse_hex_u64(b"0x1aF0"), Some(0x1AF0));
    assert_eq!(parse_hex_u64(b"deadbeef"), Some(0xDEAD_BEEF));
    assert_eq!(parse_hex_u64(b""), None);
    assert_eq!(parse_hex_u64(b"0x"), None);
    assert_eq!(parse_hex_u64(b"123g"), None);
    assert_eq!(parse_hex_u64(b"10000000000000000"), None);
}

// crates/windows-runtime/src/core/fmt_buf.rs (#[cfg(test)])
#[test]
fn fmt_buf_stack_bytes_handles_inline_and_heap_spill() {
    use core::fmt::Write as _;
    let mut buf = StackBytes::<8>::new();
    assert!(buf.is_empty());
    assert!(write!(buf, "hi {}", 42).is_ok());
    assert_eq!(buf.as_bytes(), b"hi 42");
    assert_eq!(buf.as_slice(), b"hi 42");
    assert_eq!(buf.len(), 5);
    assert!(write!(buf, "0123456789").is_ok());
    assert_eq!(buf.as_bytes(), b"hi 420123456789");
    buf.clear();
    assert!(buf.is_empty());
}

// crates/windows-runtime/src/core/com_types.rs (#[cfg(test)])
#[test]
fn com_types_guid_layout_roundtrip_and_eq_bytes_are_exact() {
    assert_eq!(core::mem::size_of::<GuidLayout>(), 16);
    let raw = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ];
    let parsed = GuidLayout::from_bytes(raw);
    assert_eq!(parsed, IID_IUNKNOWN);
    assert!(parsed.eq_bytes(&raw));
    assert_eq!(parsed.to_bytes(), raw);
    assert!(!parsed.eq_bytes(&[0u8; 16]));
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan (RED)**

Run: `cargo test -p windows-runtime core::bytes core::fmt_buf core::com_types`
Expected: FAIL compile (`cannot find function read_u16_le`, `cannot find type StackBytes`, `cannot find struct GuidLayout`).

- [ ] **Step 3: Implementasikan `bytes.rs`, `fmt_buf.rs`, `com_types.rs` dan re-export di `linux-host/src/lib.rs`**

- `crates/windows-runtime/src/core/bytes.rs`:
  - Seluruh reader/writer memakai `off.checked_add(N)` + `data.get(off..end)` + `TryFrom` + `from_le_bytes`/`to_le_bytes` (0 `unsafe`, 0 cast `as`).
  - `align_up_usize`/`align_up_u64`/`align_down_u64` memvalidasi `align.is_power_of_two()` sebelum mask `!(align - 1)` dan `checked_add(align - 1)`; `align_up_page_nonzero(size)` memakai `size.max(1)` lalu `align_up_usize(..., 4096)` + `NonZeroUsize::new`.
  - `push_hex_u64` (lowercase, tanpa leading zero kecuali `"0"`), `push_hex_u64_fixed16` (16 digit lowercase), keduanya berhenti aman bila `*pos >= out.len()`. `parse_hex_u64` menerima opsional prefix `0x`/`0X`, menolak slice kosong atau karakter non-hex, dan memakai `checked_mul(16)` + `checked_add`.
- `crates/windows-runtime/src/core/fmt_buf.rs`:
  - `pub struct StackBytes<const N: usize> { bytes: SmallVec<[u8; N]> }` dengan `new()`, `as_bytes(&self) -> &[u8]`, `as_slice(&self) -> &[u8]`, `clear(&mut self)`, `len(&self) -> usize`, `is_empty(&self) -> bool`, `Default`, dan `impl<const N: usize> core::fmt::Write for StackBytes<N>`.
  - `pub type StackLineBuf = StackBytes<256>;`.
- `crates/windows-runtime/src/core/com_types.rs`:
  - `GuidLayout` dengan `const _: () = assert!(core::mem::size_of::<GuidLayout>() == 16);`, `pub const fn from_bytes(b: [u8; 16]) -> Self`, `pub const fn to_bytes(self) -> [u8; 16]`, `pub const fn eq_bytes(&self, other: &[u8; 16]) -> bool`.
  - Seluruh konstanta `HRESULT` standar + `IID_IUNKNOWN`.
- `crates/linux-host/src/lib.rs`: tambahkan `pub use windows_runtime::core::fmt_buf::{StackBytes, StackLineBuf};`.
- Lengkapi komentar kernel-doc pada seluruh item publik.

- [ ] **Step 4: Verifikasi GREEN (Unit test + Miri + Clippy)**

Run: `cargo test -p windows-runtime && cargo +nightly miri test -p windows-runtime -- core::bytes core::fmt_buf core::com_types && cargo clippy -p windows-runtime -p linux-host --all-targets -- -D warnings`
Expected: PASS seluruh test (termasuk Miri) dan 0 warning Clippy.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/core/bytes.rs crates/windows-runtime/src/core/fmt_buf.rs crates/windows-runtime/src/core/com_types.rs crates/windows-runtime/src/core/mod.rs crates/linux-host/src/lib.rs
git commit -m "feat(windows-runtime): add core bytes, fmt_buf, and com_types reusable modules"
```

---

### Task 2: Lapis 1b — `SymbolStatus::Bundled` & Pemangkasan Katalog Kategori B2 (`windows-runtime`)

**Files:**
- Modify: `crates/windows-runtime/src/symbols/types.rs`
- Modify: `crates/windows-runtime/src/symbols/registry.rs`
- Modify: `crates/windows-runtime/src/symbols/catalog_crt_plugins.rs`
- Modify: `crates/windows-runtime/src/symbols/catalog_browser_gui.rs`
- Modify: `crates/windows-runtime/src/symbols/tests.rs`
- Modify: `crates/windows-runtime/src/core/diagnostics.rs`

**Interfaces:**
- Consumes: `windows_runtime::symbols::{SymbolId, SymbolRegistry, ImportAuditReport, AuditedSymbol}`
- Produces:
  - `windows_runtime::symbols::types::BUNDLED_SIDECAR_DLLS: &[&str]` (16 DLL sidecar resmi lowercase)
  - `windows_runtime::symbols::types::is_bundled_sidecar_dll(canonical_library: &str) -> bool`
  - `SymbolStatus::Bundled` (varian baru pada `SymbolStatus`)
  - `ImportAuditReport.bundled_count: usize`
  - `format_inspect_report`: mencetak `[BUNDLED]` untuk `SymbolStatus::Bundled`; baris ringkasan `Summary: R ready, B bundled, M missing` jika `bundled_count > 0`, atau `Summary: R ready, M missing` jika `bundled_count == 0`.

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `SymbolStatus::Bundled`, prioritas `Ready > Bundled`, dan format `Summary:`**

Tambahkan test di `crates/windows-runtime/src/symbols/tests.rs` dan `crates/windows-runtime/src/core/diagnostics.rs`:

```rust
// crates/windows-runtime/src/symbols/tests.rs
#[test]
fn symbols_audit_classifies_bundled_sidecar_dlls_without_missing() {
    let reg = SymbolRegistry::full();
    for dll in ["msvcp140.dll", "concrt140.dll", "comctl32.dll", "d3d9.dll", "xaudio2_9.dll", "d3d12core.dll"] {
        assert!(is_bundled_sidecar_dll(dll), "expected bundled: {dll}");
    }
    assert!(!is_bundled_sidecar_dll("kernel32.dll"));
    assert!(!is_bundled_sidecar_dll("unknown_foreign.dll"));

    // Review Focus #4: simbol native di vcruntime140.dll tetap Ready,
    // sementara simbol yang dipangkas dari katalog tidak lagi Ready.
    assert!(reg.resolve("vcruntime140.dll", "__C_specific_handler").is_some());
    assert_eq!(reg.resolve("msvcp140.dll", "?_Xlength_error@std@@YAXPEBD@Z"), None);
    assert_eq!(reg.resolve("concrt140.dll", "?wait@Concurrency@@YAXI@Z"), None);
    assert_eq!(reg.resolve("comctl32.dll", "InitCommonControlsEx"), None);
    assert_eq!(reg.resolve("d3d9.dll", "Direct3DCreate9Ex"), None);

    let mut imports = ImportTable::default();
    imports.libraries.push(make_lib("KERNEL32.DLL", "kernel32.dll"));
    imports.libraries.push(make_lib("VCRUNTIME140.DLL", "vcruntime140.dll"));
    imports.libraries.push(make_lib("MSVCP140.DLL", "msvcp140.dll"));
    imports.libraries.push(make_lib("D3D9.DLL", "d3d9.dll"));
    imports.libraries.push(make_lib("FOREIGN.DLL", "foreign.dll"));
    imports.symbols.push(ImportedSymbol {
        library_index: 0,
        lookup: SymbolLookup::Name("ExitProcess"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2000),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 1,
        lookup: SymbolLookup::Name("memcpy"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2008),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 2,
        lookup: SymbolLookup::Name("?_Xlength_error@std@@YAXPEBD@Z"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2010),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 3,
        lookup: SymbolLookup::Name("Direct3DCreate9Ex"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2018),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 4,
        lookup: SymbolLookup::Name("UnknownExport"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2020),
    });

    let report = reg.audit_imports(&imports);
    assert_eq!(report.ready_count, 2);
    assert_eq!(report.bundled_count, 2);
    assert_eq!(report.missing_count, 1);
    assert!(matches!(report.entries[0].status, SymbolStatus::Ready(_)));
    assert!(matches!(report.entries[1].status, SymbolStatus::Ready(_)));
    assert_eq!(report.entries[2].status, SymbolStatus::Bundled);
    assert_eq!(report.entries[3].status, SymbolStatus::Bundled);
    assert_eq!(report.entries[4].status, SymbolStatus::Missing);
}

// crates/windows-runtime/src/core/diagnostics.rs (#[cfg(test)])
#[test]
fn diagnostics_format_inspect_report_emits_bundled_tag_and_conditional_summary() {
    let bytes = minimal_pe_bytes();
    let pe = match PortableExecutable::parse(&bytes) {
        Ok(p) => p,
        Err(err) => panic!("expected valid PE32+, got: {err:?}"),
    };
    let mut dll = SmallVec::<[u8; 32]>::new();
    dll.extend_from_slice(b"msvcp140.dll");
    let mut report = ImportAuditReport {
        entries: SmallVec::new(),
        ready_count: 1,
        bundled_count: 1,
        missing_count: 0,
    };
    report.entries.push(AuditedSymbol {
        library_name: "kernel32.dll",
        canonical_library: SmallVec::from_slice(b"kernel32.dll"),
        lookup: SymbolLookup::Name("ExitProcess"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2000),
        status: SymbolStatus::Ready(SymbolId::ExitProcess),
    });
    report.entries.push(AuditedSymbol {
        library_name: "msvcp140.dll",
        canonical_library: dll,
        lookup: SymbolLookup::Name("?_Xlength_error@std@@YAXPEBD@Z"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2008),
        status: SymbolStatus::Bundled,
    });
    let mut out = String::new();
    assert!(format_inspect_report(&mut out, &pe, &report).is_ok());
    assert!(out.contains("  [BUNDLED] msvcp140.dll!?_Xlength_error@std@@YAXPEBD@Z\n"));
    assert!(out.ends_with("Summary: 1 ready, 1 bundled, 0 missing\n"));

    // Review Focus #4: saat bundled_count == 0, format lama tetap dipertahankan tanpa kata "bundled".
    report.entries.pop();
    report.bundled_count = 0;
    out.clear();
    assert!(format_inspect_report(&mut out, &pe, &report).is_ok());
    assert!(!out.contains("bundled"));
    assert!(out.ends_with("Summary: 1 ready, 0 missing\n"));
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p windows-runtime symbols_audit_classifies_bundled diagnostics_format_inspect_report_emits_bundled`
Expected: FAIL compile (`SymbolStatus::Bundled`, `is_bundled_sidecar_dll`, `bundled_count` belum ada).

- [ ] **Step 3: Implementasikan `SymbolStatus::Bundled`, `BUNDLED_SIDECAR_DLLS`, `format_inspect_report`, dan pangkas 126 entri Kategori B2**

1. `crates/windows-runtime/src/symbols/types.rs`:
   - Tambahkan `pub const BUNDLED_SIDECAR_DLLS: &[&str]` berisi tepat 16 DLL lowercase dari Spec §5.1:
     - Wine 10.0 (10): `"vcruntime140.dll"`, `"vcruntime140_1.dll"`, `"msvcp140.dll"`, `"msvcp140_1.dll"`, `"msvcp140_2.dll"`, `"concrt140.dll"`, `"xaudio2_9.dll"`, `"comctl32.dll"`, `"riched20.dll"`, `"msftedit.dll"`.
     - DXVK (4): `"d3d9.dll"`, `"d3d10core.dll"`, `"d3d11.dll"`, `"dxgi.dll"`.
     - vkd3d-proton (2): `"d3d12.dll"`, `"d3d12core.dll"`.
   - Tambahkan `pub fn is_bundled_sidecar_dll(canonical_library: &str) -> bool`.
   - Tambahkan varian `Bundled` pada `pub enum SymbolStatus`.
   - Tambahkan `pub bundled_count: usize` pada `pub struct ImportAuditReport<'a>` dan ekspor ulang `BUNDLED_SIDECAR_DLLS`, `is_bundled_sidecar_dll` di `symbols/mod.rs`.
2. `crates/windows-runtime/src/symbols/registry.rs`:
   - Di `audit_imports`, cek `self.lookup(canonical_str, import.lookup)` terlebih dulu:
     - `Some(id)` → `ready_count += 1`, `SymbolStatus::Ready(id)`
     - `None` jika `is_bundled_sidecar_dll(canonical_str)` → `bundled_count += 1`, `SymbolStatus::Bundled`
     - `None` selain itu → `missing_count += 1`, `SymbolStatus::Missing`
3. `crates/windows-runtime/src/core/diagnostics.rs`:
   - Tambahkan lengan `SymbolStatus::Bundled => "BUNDLED"` pada `format_inspect_report`.
   - Jika `report.bundled_count > 0`, tulis `Summary: {} ready, {} bundled, {} missing`, selain itu tetap `Summary: {} ready, {} missing`.
   - Tambahkan `bundled_count: 0` pada literal `ImportAuditReport` di `diagnostics.rs:203`.
4. `crates/windows-runtime/src/symbols/catalog_crt_plugins.rs` & `catalog_browser_gui.rs`:
   - Hapus 6 entri `concrt140.dll` (`SymbolId::CrtPlugins(15..=20)`) dan 118 entri `msvcp140.dll` (`SymbolId::CrtPlugins(66..=183)`) dari `catalog_crt_plugins.rs`.
   - Hapus 2 entri (`comctl32.dll!InitCommonControlsEx`, `d3d9.dll!Direct3DCreate9Ex`) dari `catalog_browser_gui.rs`.
5. `crates/windows-runtime/src/symbols/tests.rs`:
   - Perbarui jumlah total katalog: `crt_plugins` `1249 → 1125`, `full` `1819 → 1693` (dan sesuaikan test `symbols/tests.rs:489,500-501,539,544` yang sebelumnya mencari `msvcp140`/`concrt140`/`comctl32`/`d3d9` sebagai `Ready` agar memverifikasi `is_bundled_sidecar_dll`).

- [ ] **Step 4: Verifikasi GREEN (`windows-runtime` tests + Miri + Clippy)**

Run: `cargo test -p windows-runtime && cargo +nightly miri test -p windows-runtime && cargo clippy -p windows-runtime --all-targets -- -D warnings`
Expected: PASS semua test `windows-runtime` (termasuk Miri) dan 0 warning Clippy. (Catatan: crate hilir `linux-host`/`executable-runner` akan disinkronkan di Task 3.)

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/symbols/ crates/windows-runtime/src/core/diagnostics.rs
git commit -m "feat(windows-runtime): add SymbolStatus::Bundled and prune 126 sidecar no-op catalog entries"
```

---

### Task 3: Pemangkasan Kategori A (A1–A5) & Kategori B1/B3 (`linux-host`, `wayland-runner`, `executable-runner`, `.gitignore`)

**Files:**
- Delete: `crates/linux-host/src/win32/msvcrt/stl_stubs.rs`
- Modify: `.gitignore`
- Modify: `crates/linux-host/src/win32/handles.rs:1-430`
- Modify: `crates/linux-host/src/win32/mod.rs:1-140`
- Modify: `crates/linux-host/src/win32/msvcrt/mod.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/tests.rs:215-250`
- Modify: `crates/linux-host/src/win32/misc/desktop_stubs.rs:1-225`
- Modify: `crates/linux-host/src/win32/misc/system_stubs.rs:1-20,695-725`
- Modify: `crates/linux-host/src/win32/misc/tests.rs:1-110,205-230`
- Modify: `crates/linux-host/src/win32/ntdll/virtual_mem.rs:180-192`
- Modify: `crates/linux-host/src/win32/kernel32/ext_a.rs:1-25,550-650`
- Modify: `crates/wayland-runner/src/backend/wayland/pointer_constraints.rs:745-768`
- Modify: `crates/executable-runner/tests/e2e_runtime_core.rs:145-175,255-295`

**Interfaces:**
- Consumes: `windows_runtime::symbols::SymbolStatus::Bundled` (Task 2)
- Produces:
  - `linux_host::win32::handles::ALL_BUILTIN_HANDLES` berjumlah `84` (menghapus 5 slot: `BUILTIN_MSVCP140_HANDLE`, `BUILTIN_CONCRT140_HANDLE`, `BUILTIN_COMCTL32_HANDLE`, `BUILTIN_D3D9_HANDLE`, `BUILTIN_MSFTEDIT_HANDLE`; mempertahankan `BUILTIN_DINPUT8_HANDLE` dan slot `0x32` `dwrite`).
  - `pe64_module_handle_for(slot: ModuleHandle) -> ModuleHandle` memakai pencarian kompak pada `ALL_BUILTIN_HANDLES` sehingga slot `0x55..=0x59` tetap terpetakan ke stub PE64 4 KiB valid dan slot terhapus tidak terpetakan.

- [ ] **Step 1: Tulis / perbarui unit test gagal (RED) untuk Review Focus #1 (sparse slot handle) dan penghapusan registrasi stub kosong**

1. Di `crates/linux-host/src/win32/handles.rs` (`mod tests`):
   - Ubah `assert_eq!(count, 89)` → `assert_eq!(count, 84)` dan array `seen` menjadi `[0u64; 84]`.
   - Tambahkan asersi Review Focus #1 di `all_builtin_module_handles_point_to_distinct_minimal_pe64_headers`:
     - `pe64_module_handle_for(BUILTIN_D3DCOMPILER_47_HANDLE)` (`0x57`), `pe64_module_handle_for(BUILTIN_MFREADWRITE_HANDLE)` (`0x58`), dan `pe64_module_handle_for(BUILTIN_TDH_HANDLE)` (`0x59`) semua berubah menjadi alamat PE64 valid (bukan raw slot `0xFFFF_...`).
     - Slot terhapus `ModuleHandle(0xFFFF_0000_0000_0037)` tidak lagi dipetakan (kembali sama dengan input).
2. Di `crates/linux-host/src/win32/mod.rs` (atau `misc/tests.rs`): tambahkan test `core_builtins_omit_pruned_sidecar_and_shadow_dinput8_registrations` yang memanggil `register_core_builtins` ke `ModuleLoader` lokal dan memverifikasi `"msvcp140.dll"`, `"msvcp140_1.dll"`, `"msvcp140_2.dll"`, `"concrt140.dll"`, `"comctl32.dll"`, `"d3d9.dll"`, `"msftedit.dll"`, dan `"dinput8.dll"` TIDAK terdaftar, sementara `"vcruntime140.dll"`, `"vcruntime140_1.dll"`, dan `"d3dcompiler_47.dll"` tetap terdaftar.

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host handles::tests`
Expected: FAIL (`assertion left == right failed: left: 89, right: 84`).

- [ ] **Step 3: Terapkan seluruh pemangkasan Kategori A1–A5 & B1/B3**

1. **A1 (`.gitignore`):** Tambahkan `__pycache__/` dan `*.pyc` ke `.gitignore`. *(Catatan: file untracked `.json` dan `scripts/__pycache__/` yang berada di root repo utama `Dolphin-Shadow/` — di luar `.worktrees/wave-2` — tidak dimodifikasi saat di worktree ini, dan dibersihkan secara eksplisit saat verifikasi akhir / merge.)*
2. **A2 (`crates/linux-host/src/win32/ntdll/virtual_mem.rs:182-188`):** Ringkas cabang redundan `if !is_in_guest_arena(...) { return STATUS_CONFLICTING_ADDRESSES; } STATUS_CONFLICTING_ADDRESSES` beserta komentar usangnya menjadi satu `STATUS_CONFLICTING_ADDRESSES`. **Jangan sentuh** baris 288–296 (`end_u64 > effective_high`) maupun `custom_align`.
3. **A3 (`system_stubs.rs`, `win32/mod.rs`, `kernel32/ext_a.rs`):**
   - Hapus `dinput8_direct_input8_create` & `resolve_dinput8_symbol` dari `crates/linux-host/src/win32/misc/system_stubs.rs` (dan hapus re-export `BUILTIN_DINPUT8_HANDLE` dari `system_stubs.rs` bila tidak dipakai di `misc`, namun **pertahankan** `pub const BUILTIN_DINPUT8_HANDLE` di `handles.rs` dan `ALL_BUILTIN_HANDLES` karena dipakai `wayland-runner::win32::input_api::dinput8`).
   - Hapus pendaftaran `"dinput8.dll"` di `crates/linux-host/src/win32/mod.rs`.
   - Di `crates/linux-host/src/win32/kernel32/ext_a.rs`: hapus import & pemanggilan `resolve_dinput8_symbol` di test `os_ext_a_*` dan perbarui `assert_eq!(resolved, 80)` → `assert_eq!(resolved, 79)`.
4. **A4 (`crates/executable-runner/tests/e2e_runtime_core.rs:153,260-295`):**
   - Ganti helper path hardcoded `/home/budicuy/Faugus/stella-sora/drive_c/windows/system32` dengan fungsi helper yang memeriksa env `WIN64_DXVK_DIR` lalu fallback `<repo>/build/runtime-dlls/dxvk` (skip bersih bila direktori/file tidak tersedia).
   - Perbarui `dxvk_inspect_reports_zero_non_graphics_missing` agar memverifikasi tidak ada baris `[MISSING]` non-grafis dan tidak lagi mengunci teks basi `"199 ready, 1 missing"`.
5. **A5 (`crates/wayland-runner/src/backend/wayland/pointer_constraints.rs:749-762`):** Pindahkan doc comment `pump_display_step` tepat ke atas `pub fn pump_display_step`, bukan di atas `DisplayPumpOps`.
6. **B1 (`stl_stubs.rs`, `msvcrt/mod.rs`, `msvcrt/tests.rs`, `win32/mod.rs`, `handles.rs`):**
   - Hapus `crates/linux-host/src/win32/msvcrt/stl_stubs.rs` (`git rm`).
   - Hapus `mod stl_stubs;` dan re-export `BUILTIN_MSVCP140_HANDLE`, `BUILTIN_CONCRT140_HANDLE`, `resolve_msvcp140_symbol`, `resolve_concrt140_symbol` dari `crates/linux-host/src/win32/msvcrt/mod.rs`.
   - Hapus registrasi `msvcp140.dll`, `msvcp140_1.dll`, `msvcp140_2.dll`, `concrt140.dll` di `crates/linux-host/src/win32/mod.rs` (pertahankan `vcruntime140.dll` dan `vcruntime140_1.dll`).
   - Hapus `msvcp140.dll`/`concrt140.dll` match arms dan `assert_eq!(msvcp_count, 118)` / `assert_eq!(concrt_count, 6)` di `crates/linux-host/src/win32/msvcrt/tests.rs`.
7. **B3 (`desktop_stubs.rs`, `win32/mod.rs`, `handles.rs`, `misc/tests.rs`):**
   - Hapus `BUILTIN_COMCTL32_HANDLE`, `BUILTIN_D3D9_HANDLE`, `comctl32_init_common_controls_ex`, `d3d9_direct3d_create9_ex`, `resolve_comctl32_symbol`, `resolve_d3d9_symbol` dari `crates/linux-host/src/win32/misc/desktop_stubs.rs`.
   - Hapus registrasi `comctl32.dll`, `d3d9.dll`, `msftedit.dll` dari `crates/linux-host/src/win32/mod.rs`.
   - Hapus 5 konstanta & entri `ALL_BUILTIN_HANDLES` (`BUILTIN_MSVCP140_HANDLE`, `BUILTIN_CONCRT140_HANDLE`, `BUILTIN_COMCTL32_HANDLE`, `BUILTIN_D3D9_HANDLE`, `BUILTIN_MSFTEDIT_HANDLE`) dari `crates/linux-host/src/win32/handles.rs`, dan ubah `pe64_module_handle_for` memakai lookup kompak `ALL_BUILTIN_HANDLES.iter().position(|&(_, h)| h == slot)` terhadap `BUILTIN_PE_STUBS` berukuran `ALL_BUILTIN_HANDLES.len()` (`84`).
   - Perbarui `crates/linux-host/src/win32/misc/tests.rs`: hapus asersi `comctl32`/`d3d9`, ubah `named_count: 82 → 80`, hapus test `d3d9_builtin_uses_fallback_after_disk_priority`.

- [ ] **Step 4: Verifikasi GREEN seluruh workspace (Clippy + tests)**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -p executable-runner --no-fail-fast && cargo test -p wayland-runner -- --test-threads=1`
Expected: 0 warning Clippy dan seluruh test PASS (termasuk Review Focus #1 pada `handles::tests`).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "refactor: prune dead code, no-op wine/dxvk overlap stubs, and harden sparse builtin handle lookup"
```

---

### Task 4: Migrasi Seluruh Pemanggil ke Lapis 1 (`core::bytes`, `StackBytes`, `com_types`)

**Files:**
- Modify (fmt_buf — 10 adapter):
  - `crates/executable-runner/src/main.rs:35-60` (`ErrorWriter`)
  - `crates/linux-host/src/debug/crash_format.rs:410-440` (`ExitBuf`)
  - `crates/linux-host/src/debug/mod.rs:125-160` (`StackDebugWriter`)
  - `crates/linux-host/src/debug/stub_log.rs:55-80` (`StubLineBuf`)
  - `crates/linux-host/src/runtime/image_loader.rs:40-75` (`ReportBuffer`)
  - `crates/linux-host/src/runtime/state.rs:40-75` (`StackWriter`)
  - `crates/linux-host/src/win32/kernel32/common.rs:485-515` (`StackFmtBuf`)
  - `crates/linux-host/src/win32/msvcrt/string_math.rs:10-45` (`FmtBytes`)
  - `crates/linux-host/src/win32/ws2_32/dns.rs:60-85,395-425` (`FmtBuf`, `StackSmallBuf`)
- Modify (bytes/align/hex):
  - `crates/windows-runtime/src/net_crypto/digest.rs:50-70`
  - `crates/windows-runtime/src/core/unwind/parser.rs:10-25`
  - `crates/windows-runtime/src/core/pe_synth.rs:75-90`
  - `crates/windows-runtime/src/core/virtual_memory.rs:80-100`
  - `crates/linux-host/src/debug/crash_format.rs:20-55`
  - `crates/linux-host/src/debug/call_ring.rs:160-190`
  - `crates/linux-host/src/platform/{allocator.rs:18-35, trap_thunk.rs:40-55, nt_syscall_trap.rs:125-150}`
  - `crates/linux-host/src/runtime/{guest_va.rs:20-35, module_loader/mod.rs:95-115, process_heap.rs:230-250, thread/manager.rs:755-770}`
  - `crates/linux-host/src/win32/{misc/os_support.rs:10-30, kernel32/common.rs:120-135, kernel32/memory.rs:465-495, ntdll/virtual_mem.rs:58-75}`
  - `crates/wayland-runner/src/backend/process/exe_icon.rs:60-85`
- Modify (com_types / `GuidLayout` / `HRESULT`):
  - `crates/windows-runtime/src/core/path_cch.rs:5-15`
  - `crates/linux-host/src/win32/{dwrite/mod.rs:75-85, misc/desktop_stubs.rs:8-15, misc/system_stubs.rs:18-22, ole_tls.rs:8-20, kernel32/tests/compat.rs:200-210}`
  - `crates/wayland-runner/src/win32/{ole/wasapi.rs:24-35,120-135, ole/oleaut32.rs:605-615, ole/hglobal_stream.rs:9-20, input_api/dinput8/mod.rs:25-35, gdi32/uniscribe.rs:5-12, user32/stubs.rs:648-655}`

**Interfaces:**
- Consumes: `windows_runtime::core::{bytes, fmt_buf, com_types}` dan `linux_host::{StackBytes, StackLineBuf}` (Task 1)
- Produces: Nol definisi duplikat `impl core::fmt::Write` berbasis `SmallVec`, `read_u*_le`, `align_up*`, `push_hex_u64`, `GuidLayout`, maupun konstanta `HRESULT` standar di seluruh workspace (kecuali `portable-executable/src/reader.rs` yang mandiri).

- [ ] **Step 1: Migrasikan seluruh 10 adapter `impl core::fmt::Write` ke `StackBytes<N>` / `StackLineBuf`**

Ganti seluruh 10 adapter (`ErrorWriter` → `StackLineBuf`, `ExitBuf` → `StackBytes<96>`, `StackDebugWriter` → `StackLineBuf`, `StubLineBuf` → `StackLineBuf`, `ReportBuffer` → `StackBytes<1024>`, `StackWriter` → `StackLineBuf`, `StackFmtBuf` → `StackBytes<96>`, `FmtBytes` → `StackBytes<64>`, `FmtBuf` → `StackBytes<32>`, `StackSmallBuf` → `StackBytes<64>`) dan hapus seluruh 10 `struct` + `impl core::fmt::Write` lokalnya. *(Seluruh 10 adapter sudah memakai `SmallVec` di luar signal handler `SIGSEGV`, sehingga 100% langsung tergantikan oleh `StackBytes<N>`.)*

- [ ] **Step 2: Migrasikan seluruh helper `read_u*_le`, `align_up*`, `push_hex_u64`, `parse_hex_u64` ke `windows_runtime::core::bytes`**

Ganti seluruh fungsi lokal duplikat pada daftar file di atas dengan import langsung dari `windows_runtime::core::bytes::*` (pertahankan `portable-executable/src/reader.rs` tetap mandiri agar tidak memicu cyclic dependency).

- [ ] **Step 3: Migrasikan seluruh `GuidLayout` dan konstanta `HRESULT` standar ke `windows_runtime::core::com_types`**

- Hapus definisi lokal `struct GuidLayout` di `wayland-runner/src/win32/ole/wasapi.rs` dan ganti dengan `pub use windows_runtime::core::com_types::GuidLayout;`.
- Ganti seluruh konstanta `S_OK`, `S_FALSE`, `E_NOTIMPL`, `E_NOINTERFACE`, `E_POINTER`, `E_INVALIDARG`, `E_OUTOFMEMORY`, `E_FAIL`, `CLASS_E_CLASSNOTAVAILABLE`, `CO_E_NOTINITIALIZED` di 12 file target dengan import dari `windows_runtime::core::com_types` (untuk file yang memakai tipe `i32` seperti `hglobal_stream.rs` dan `user32/stubs.rs:651`, gunakan `i32::from_ne_bytes(E_INVALIDARG.to_ne_bytes())` dari konstanta tunggal `com_types`).

- [ ] **Step 4: Verifikasi GREEN (audit grep nol duplikat + Miri + Clippy + seluruh test workspace)**

Run:
```bash
rg -n 'struct GuidLayout|impl.*core::fmt::Write for' crates/ && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo test -p windows-runtime -p linux-host -p executable-runner && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: Hanya `com_types.rs` yang mendefinisikan `struct GuidLayout`, hanya `fmt_buf.rs` yang mengimplementasikan `core::fmt::Write`, 0 warning Clippy, Miri PASS, dan seluruh test PASS.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "refactor: consolidate fmt_buf, byte/align/hex helpers, GuidLayout, and HRESULT constants across workspace"
```

---

### Task 5: Lapis 2a — `linux-host::win32::guest_mem` & Migrasi 20+ Pemanggil + Update `AGENTS.md`

**Files:**
- Create: `crates/linux-host/src/win32/guest_mem.rs`
- Modify: `crates/linux-host/src/win32/mod.rs`
- Modify (`linux-host` callers):
  - `crates/linux-host/src/ipc/named_pipe/mod.rs`
  - `crates/linux-host/src/win32/advapi32/{registry_store.rs, scm.rs, security_etw.rs}`
  - `crates/linux-host/src/win32/crypt32/{provider.rs, wintrust.rs}`
  - `crates/linux-host/src/win32/dwrite/{factory.rs, glyph_run.rs}`
  - `crates/linux-host/src/win32/kernel32/{common.rs, compat_ext.rs, ext_a.rs, ext_types.rs, file_ops.rs, resources.rs}`
  - `crates/linux-host/src/win32/misc/os_support.rs`
  - `crates/linux-host/src/win32/msvcrt/{convert_locale.rs, mod.rs, ucrt_wine_compat.rs}`
  - `crates/linux-host/src/win32/ntdll/registry.rs`
  - `crates/linux-host/src/win32/ntoskrnl/mod.rs`
- Modify (`wayland-runner` callers):
  - `crates/wayland-runner/src/win32/winhttp/transport.rs`
  - `crates/wayland-runner/src/win32/user32/{window.rs, compat_ext.rs, clipboard_timer.rs, state.rs, stubs.rs}`
  - `crates/wayland-runner/src/win32/gdiplus/mod.rs`
  - `crates/wayland-runner/src/win32/input_api/hid/mod.rs`
- Modify: `AGENTS.md` (§10 peta direktori)

**Interfaces:**
- Consumes: `portable_executable::VirtualAddress`, `smallvec::SmallVec`, `windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8}`
- Produces (`pub mod guest_mem` di `linux_host::win32`):
  - `pub const MAX_GUEST_CSTR_LEN: usize = 32_768;`
  - `pub unsafe fn read_ansi_bytes<'a>(ptr: *const u8, max_len: usize) -> Option<&'a [u8]>`
  - `pub unsafe fn read_ansi_str<'a>(ptr: *const u8, max_len: usize) -> Option<&'a str>`
  - `pub unsafe fn read_wide_units(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u16; 260]>>`
  - `pub unsafe fn read_wide_utf8(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u8; 256]>>`
  - `pub unsafe fn read_wide_slice_utf8(ptr: *const u16, unit_len: usize) -> Option<SmallVec<[u8; 256]>>`
  - `pub unsafe fn read_unicode_string_utf8(ustr_ptr: *const u8) -> Option<SmallVec<[u8; 256]>>`
  - `pub fn encode_utf16_nul(utf8: &[u8]) -> SmallVec<[u16; 260]>`
  - `pub unsafe fn ansi_to_wide_nul(ptr: *const u8) -> Option<SmallVec<[u16; 260]>>`
  - `pub unsafe fn write_wide_from_utf8(dst: *mut u16, cap_units: usize, src: &[u8]) -> usize`
  - `pub unsafe fn write_out_u32(ptr: *mut u32, val: u32)`
  - `pub unsafe fn write_out_u64(ptr: *mut u64, val: u64)`
  - `pub fn fn_addr_to_va(addr: usize) -> Option<VirtualAddress>`

- [ ] **Step 1: Tulis unit test gagal (RED) di `crates/linux-host/src/win32/guest_mem.rs`**

```rust
#[test]
fn guest_mem_wide_and_ansi_handle_valid_empty_null_max_len_and_unpaired_surrogate() {
    // SAFETY: Pointer uji berasal dari array lokal valid & null eksplisit.
    unsafe {
        assert!(read_ansi_bytes(core::ptr::null(), 64).is_none());
        assert!(read_ansi_str(core::ptr::null(), 64).is_none());
        assert_eq!(read_ansi_str(b"\0".as_ptr(), 64), Some(""));
        assert_eq!(read_ansi_str(b"abc\0".as_ptr(), 64), Some("abc"));
        assert_eq!(read_ansi_bytes(b"abcdef".as_ptr(), 4), Some(&b"abcd"[..]));

        assert!(read_wide_units(core::ptr::null(), 64).is_none());
        let ok_w = [b'A' as u16, b'B' as u16, 0u16];
        assert_eq!(read_wide_units(ok_w.as_ptr(), 64).as_deref(), Some(&[b'A' as u16, b'B' as u16][..]));
        assert_eq!(read_wide_utf8(ok_w.as_ptr(), 64).as_deref(), Some(&b"AB"[..]));
        // Unpaired high surrogate (0xD800) harus ditangani tanpa panic (replacement char U+FFFD).
        let bad_sur = [0xD800u16, b'x' as u16, 0u16];
        let decoded = read_wide_utf8(bad_sur.as_ptr(), 64).unwrap_or_else(|| panic!("expected decoded"));
        assert!(decoded.ends_with(b"x"));
        assert_eq!(ansi_to_wide_nul(b"hi\0".as_ptr()).as_deref(), Some(&[b'h' as u16, b'i' as u16, 0][..]));
        assert_eq!(encode_utf16_nul(b"ok").as_slice(), &[b'o' as u16, b'k' as u16, 0]);
    }
}

#[test]
fn guest_mem_read_wide_handles_odd_aligned_buffer_and_missing_nul_at_max_units() {
    // Review Focus #3: buffer UTF-16 pada alamat ganjil (unaligned) & tanpa NUL hingga max_units.
    let mut raw = [0u8; 11];
    raw[1..3].copy_from_slice(&(b'X' as u16).to_le_bytes());
    raw[3..5].copy_from_slice(&(b'Y' as u16).to_le_bytes());
    raw[5..7].copy_from_slice(&(b'Z' as u16).to_le_bytes());
    raw[7..9].copy_from_slice(&(b'!' as u16).to_le_bytes());
    // SAFETY: `raw[1..9]` valid 4 unit UTF-16LE pada alamat tidak ter-align 2 byte.
    unsafe {
        let ptr = raw.as_ptr().add(1).cast::<u16>();
        let units = read_wide_units(ptr, 3).unwrap_or_else(|| panic!("expected 3 units"));
        assert_eq!(units.as_slice(), &[b'X' as u16, b'Y' as u16, b'Z' as u16]);
        let utf8 = read_wide_slice_utf8(ptr, 4).unwrap_or_else(|| panic!("expected 4 units"));
        assert_eq!(utf8.as_slice(), b"XYZ!");
    }
}

#[test]
fn guest_mem_write_wide_handles_zero_cap_exact_fit_and_truncation_with_nul() {
    let mut out = [0xFFFFu16; 6];
    // SAFETY: `out` valid writable 6 unit.
    unsafe {
        // cap == 0 -> tidak menulis, mengembalikan kebutuhan unit (termasuk NUL) atau jumlah unit sesuai kontrak.
        assert_eq!(write_wide_from_utf8(out.as_mut_ptr(), 0, b"hello"), 6);
        assert_eq!(out[0], 0xFFFF);
        // Exact fit (5 + NUL = 6)
        assert_eq!(write_wide_from_utf8(out.as_mut_ptr(), 6, b"hello"), 5);
        assert_eq!(&out, &[b'h' as u16, b'e' as u16, b'l' as u16, b'l' as u16, b'o' as u16, 0]);
        // Truncation (cap = 3 -> 2 char + NUL)
        let mut small = [0xFFFFu16; 3];
        assert_eq!(write_wide_from_utf8(small.as_mut_ptr(), 3, b"hello"), 2);
        assert_eq!(&small, &[b'h' as u16, b'e' as u16, 0]);
        // Null-safe out-pointer helpers
        let mut u32_out = 0u32;
        let mut u64_out = 0u64;
        write_out_u32(core::ptr::null_mut(), 7);
        write_out_u64(core::ptr::null_mut(), 9);
        write_out_u32(&mut u32_out, 7);
        write_out_u64(&mut u64_out, 9);
        assert_eq!((u32_out, u64_out), (7, 9));
    }
    assert_eq!(fn_addr_to_va(0), None);
    assert_eq!(fn_addr_to_va(0x1000).map(VirtualAddress::as_u64), Some(0x1000));
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host win32::guest_mem`
Expected: FAIL compile (`unresolved module guest_mem`).

- [ ] **Step 3: Implementasikan `crates/linux-host/src/win32/guest_mem.rs` dan ekspor di `win32/mod.rs`**

- `read_wide_units` WAJIB membaca tiap unit lewat `ptr.add(i).read_unaligned()` hingga menemukan `0` atau mencapai `max_units.min(MAX_GUEST_CSTR_LEN)`.
- `read_wide_slice_utf8` membaca `unit_len.min(MAX_GUEST_CSTR_LEN)` unit lewat `read_unaligned()` dan mendekode memakai `core::char::decode_utf16` (unpaired surrogate menjadi U+FFFD tanpa panic).
- `read_unicode_string_utf8(ustr_ptr: *const u8)` membaca `Length: u16` (offset 0) dan `Buffer: *const u16` (offset 8) pada layout `UNICODE_STRING` Win64 (16 byte) via `read_unaligned()` lalu memanggil `read_wide_slice_utf8(buf, usize::from(len_bytes / 2))`.
- `write_wide_from_utf8(dst, cap_units, src)`: bila `cap_units == 0` atau `dst.is_null()`, kembalikan `total_units + 1` (ukuran dibutuhkan termasuk NUL) tanpa menulis; bila `cap_units > 0`, tulis `n = total_units.min(cap_units - 1)` unit via `write_unaligned` + NUL di indeks `n` dan kembalikan `n`.
- `fn_addr_to_va(addr: usize) -> Option<VirtualAddress>`: kembalikan `None` jika `addr == 0`, else `u64::try_from(addr).ok().map(VirtualAddress::new)`.
- Lengkapi komentar kernel-doc (`# Safety`, `# Parameters`, `# Returns`, `# Context`) pada setiap fungsi.

- [ ] **Step 4: Migrasikan seluruh 20+ file pemanggil di `linux-host` dan `wayland-runner`, lalu perbarui `AGENTS.md` §10**

- Hapus seluruh helper lokal duplikat (`read_wide_*`, `read_ansi_*`, `read_utf16_*`, `ansi_to_wide_nul`, `write_wide_*`, `encode_utf16_nul`, `read_unicode_string*`) pada 19 file `linux-host` dan 8 file `wayland-runner` di daftar **Files**, dan ganti pemanggilannya dengan `crate::win32::guest_mem::*` / `linux_host::win32::guest_mem::*`.
- Periksa dengan teliti kontrak return value tiap pemanggil `write_wide_*` (beberapa Win32 API seperti `RegQueryValueExW` / `GetModuleFileNameW` mengharapkan ukuran termasuk/tidak termasuk NUL — sesuaikan adaptor di call-site agar perilaku Win32 100% identik!).
- Perbarui `AGENTS.md` §10 peta direktori `crates/linux-host/src/` untuk mencantumkan `guest_mem.rs` di daftar `win32/{handles.rs, guest_mem.rs, ...}`.

- [ ] **Step 5: Verifikasi GREEN (Clippy + seluruh test workspace)**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -p executable-runner && cargo test -p wayland-runner -- --test-threads=1`
Expected: 0 warning Clippy dan seluruh test PASS (termasuk 3 test baru `guest_mem`).

- [ ] **Step 6: Commit**

```bash
git add crates/linux-host/ crates/wayland-runner/ AGENTS.md
git commit -m "refactor(win32): unify guest string and out-pointer helpers into linux-host::win32::guest_mem"
```

---

### Task 6: Lapis 2b — Makro `define_stub_resolver!` & Migrasi 6 File Stub

**Files:**
- Modify: `crates/linux-host/src/debug/stub_log.rs`
- Modify: `crates/linux-host/src/win32/misc/desktop_stubs.rs`
- Modify: `crates/linux-host/src/win32/misc/system_stubs.rs`
- Modify: `crates/linux-host/src/win32/misc/os_support_net.rs`
- Modify: `crates/linux-host/src/win32/kernel32/stubs_actctx.rs`
- Modify: `crates/wayland-runner/src/win32/user32/stubs.rs`
- Modify: `crates/wayland-runner/src/win32/gdi32/stubs.rs`

**Interfaces:**
- Consumes: `linux_host::debug::stub_log::StubReturnKind`, `linux_host::define_traced_stub!`, `linux_host::win32::guest_mem::fn_addr_to_va`
- Produces:
  - `linux_host::define_traced_stub!($fn_name:ident, $dll:literal, $sym:expr, $kind:expr)` (`$sym` menerima `expr` agar `concat!("#", stringify!($ord))` valid)
  - `linux_host::define_stub_resolver!` (di-`#[macro_export]` dari `crates/linux-host/src/debug/stub_log.rs`) dengan 3 bentuk resolver:
    1. `pub fn $resolver(lookup: SymbolLookup) for $dll:literal { ... }` → `Option<portable_executable::VirtualAddress>` (mendukung `custom`, `traced`, `ordinal`, opsional `fallback`)
    2. `pub fn $resolver(name: &str) -> VirtualAddress for $dll:literal { ... }` → `Option<portable_executable::VirtualAddress>` (mendukung `custom`, `traced`, opsional `fallback`)
    3. `pub fn $resolver(name: &str) -> usize for $dll:literal { ... }` → `Option<usize>` (mendukung `custom`, `traced`, opsional `fallback`)

- [ ] **Step 1: Tulis unit test gagal (RED) untuk semua 3 bentuk `define_stub_resolver!` di `crates/linux-host/src/debug/stub_log.rs`**

```rust
#[test]
fn define_stub_resolver_dispatches_custom_traced_ordinal_fallback_and_unknown_symbols() {
    extern "win64" fn custom_fn() -> u64 { 0xCAFE }
    fn fb_resolver(name: &str) -> Option<portable_executable::VirtualAddress> {
        (name == "FallbackSym").then(|| portable_executable::VirtualAddress::new(0xBEEF))
    }

    crate::define_stub_resolver! {
        fn resolve_demo_lookup(lookup: SymbolLookup) for "demo.dll" {
            custom {
                "CustomA" | "CustomAlias" => custom_fn,
            }
            traced {
                "TracedZero" => demo_traced_zero => StubReturnKind::Zero,
                "TracedHr" => demo_traced_hr => StubReturnKind::Hresult(0x8000_4001),
            }
            ordinal {
                47 => demo_ord_47 => StubReturnKind::One,
            }
            fallback { fb_resolver }
        }
    }
    crate::define_stub_resolver! {
        fn resolve_demo_va(name: &str) -> VirtualAddress for "demo.dll" {
            traced { "VaSym" => demo_va_sym => StubReturnKind::One, }
        }
    }
    crate::define_stub_resolver! {
        fn resolve_demo_usize(name: &str) -> usize for "demo.dll" {
            custom { "RawCustom" => custom_fn, }
            traced { "RawTraced" => demo_raw_traced => StubReturnKind::Zero, }
        }
    }

    assert_eq!(
        resolve_demo_lookup(portable_executable::SymbolLookup::Name("CustomA")),
        resolve_demo_lookup(portable_executable::SymbolLookup::Name("CustomAlias"))
    );
    assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("TracedZero")).is_some());
    assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Ordinal(47)).is_some());
    assert_eq!(
        resolve_demo_lookup(portable_executable::SymbolLookup::Name("FallbackSym")),
        Some(portable_executable::VirtualAddress::new(0xBEEF))
    );
    assert!(resolve_demo_lookup(portable_executable::SymbolLookup::Name("Unknown")).is_none());
    assert!(resolve_demo_va("VaSym").is_some());
    assert!(resolve_demo_va("Nope").is_none());
    assert!(resolve_demo_usize("RawCustom").is_some());
    assert!(resolve_demo_usize("RawTraced").is_some());
    assert!(resolve_demo_usize("Nope").is_none());
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host debug::stub_log`
Expected: FAIL compile (`cannot find macro define_stub_resolver`).

- [ ] **Step 3: Implementasikan `define_stub_resolver!` di `crates/linux-host/src/debug/stub_log.rs`**

- Ubah `$sym:literal` → `$sym:expr` pada `define_traced_stub!`.
- Implementasikan `#[macro_export] macro_rules! define_stub_resolver` menggunakan `$(#[doc = ...])*` passthrough, visibilitas `$vis:vis`, blok opsional `custom { ... }`, `traced { ... }`, `ordinal { ... }`, dan `fallback { $fb:path }`.
- Di lengan `ordinal`, bangkitkan `$crate::define_traced_stub!($ofn, $dll, core::concat!("#", core::stringify!($ord)), $okind);`.
- Untuk bentuk `VirtualAddress`, gunakan `$crate::win32::guest_mem::fn_addr_to_va(addr)`.
- Pastikan ekspansi makro 100% bersih tanpa `unused_variables`, `unreachable_patterns`, atau `#[allow]`.

- [ ] **Step 4: Migrasikan seluruh 6 file stub ke `define_stub_resolver!`**

1. `crates/linux-host/src/win32/misc/desktop_stubs.rs` (seluruh 17 resolver tersisa pasca Task 3: `comdlg32`, `credui`, `cryptui`, `dhcpcsvc`, `dwmapi`, `dxva2`, `esent`, `ncrypt`, `netapi32`, `oleacc`, `uiautomationcore`, `urlmon`, `usp10`, `uxtheme`, `wevtapi`, `winspool`, `wtsapi32`).
2. `crates/linux-host/src/win32/misc/system_stubs.rs` (`avrt`, `psapi`, `rpcrt4`, `propsys` + `_ext`, `mfplat`, `mfreadwrite`, `hid` + `_ext`, `imm32` + `_ext`, `opengl32`, `userenv` + `_ext`, `wininet` + `_ext`).
3. `crates/linux-host/src/win32/misc/os_support_net.rs` (`iphlpapi`, `iphlpapi_ext`, `wldap32` 29 ordinal).
4. `crates/linux-host/src/win32/kernel32/stubs_actctx.rs` (`resolve_kernel32_stub`).
5. `crates/wayland-runner/src/win32/user32/stubs.rs` (`resolve_user32_ext_symbol`).
6. `crates/wayland-runner/src/win32/gdi32/stubs.rs` (`resolve_gdi32_ext_symbol`).

- [ ] **Step 5: Verifikasi GREEN (Clippy + test workspace + audit penurunan baris 6 file)**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -p executable-runner && cargo test -p wayland-runner -- --test-threads=1 && wc -l crates/linux-host/src/win32/misc/{desktop_stubs,system_stubs,os_support_net}.rs crates/linux-host/src/win32/kernel32/stubs_actctx.rs crates/wayland-runner/src/win32/{user32,gdi32}/stubs.rs`
Expected: 0 warning Clippy, seluruh test PASS, dan 6 file stub menyusut signifikan (`<= 650`–`750` baris).

- [ ] **Step 6: Commit**

```bash
git add crates/linux-host/src/debug/stub_log.rs crates/linux-host/src/win32/misc/ crates/linux-host/src/win32/kernel32/stubs_actctx.rs crates/wayland-runner/src/win32/user32/stubs.rs crates/wayland-runner/src/win32/gdi32/stubs.rs
git commit -m "refactor(stubs): add declarative define_stub_resolver! macro and migrate 6 stub tables"
```

---

### Task 7: Lapis 3 — `wayland-runner::win32::ole::com_base` & Migrasi COM (WASAPI, `HGlobalStream`, `DirectInput8`)

**Files:**
- Create: `crates/wayland-runner/src/win32/ole/com_base.rs`
- Modify: `crates/wayland-runner/src/win32/ole/mod.rs`
- Modify: `crates/wayland-runner/src/win32/ole/wasapi.rs`
- Modify: `crates/wayland-runner/src/win32/ole/wasapi_services.rs`
- Modify: `crates/wayland-runner/src/win32/ole/audio_render.rs`
- Modify: `crates/wayland-runner/src/win32/ole/hglobal_stream.rs`
- Modify: `crates/wayland-runner/src/win32/ole/tests.rs`
- Modify: `crates/wayland-runner/src/win32/input_api/dinput8/mod.rs`
- Modify: `crates/wayland-runner/src/win32/input_api/dinput8/device.rs`

**Interfaces:**
- Consumes: `windows_runtime::core::com_types::{GuidLayout, IID_IUNKNOWN, S_OK, E_NOINTERFACE, E_POINTER, E_INVALIDARG}` (Task 1)
- Produces (`pub(crate) mod com_base` di `wayland-runner::win32::ole`):
  - `#[repr(C)] pub(crate) struct ComHeader<V: 'static> { pub(crate) vtbl: &'static V, pub(crate) refcount: AtomicU32 }` (`pub(crate) const fn new(vtbl: &'static V) -> Self`)
  - `pub(crate) trait ComObject: Sized { fn refcount(&self) -> &AtomicU32; }`
  - `pub(crate) unsafe fn com_add_ref<T: ComObject>(this: *mut T) -> u32`
  - `pub(crate) unsafe fn com_release<T: ComObject>(this: *mut T) -> u32` (memakai `fetch_sub(1, AcqRel)` + `core::sync::atomic::fence(Ordering::Acquire)` + `drop(Box::from_raw(this))`)
  - `pub(crate) unsafe fn com_query_interface<T: ComObject>(this: *mut T, riid: *const GuidLayout, ppv: *mut *mut c_void, supported_iids: &[GuidLayout]) -> u32`
  - `macro_rules! define_com_iunknown` (lengan standar `(*mut Obj, *const GuidLayout, *mut *mut u8) -> u32` dan lengan `raw_ptr` `(*mut Obj, *const u8, *mut *mut c_void) -> u32`)

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `com_base` & Review Focus #2 (4 `impl Drop` + 2 dual-interface `offset_of!`)**

Tambahkan test di `crates/wayland-runner/src/win32/ole/com_base.rs` (`#[cfg(test)]`) dan `crates/wayland-runner/src/win32/ole/tests.rs`:

```rust
// crates/wayland-runner/src/win32/ole/com_base.rs (#[cfg(test)])
#[test]
fn com_base_add_ref_release_and_query_interface_manage_lifetime_safely() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    const IID_DUMMY: GuidLayout = GuidLayout {
        data1: 0x1122_3344,
        data2: 0x5566,
        data3: 0x7788,
        data4: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    const IID_OTHER: GuidLayout = GuidLayout {
        data1: 0x99AA_BBCC,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    #[repr(C)]
    struct DummyVtbl { _unused: u64 }
    static DUMMY_VTBL: DummyVtbl = DummyVtbl { _unused: 0 };
    #[repr(C)]
    struct DummyObj {
        header: ComHeader<DummyVtbl>,
        drops: Arc<AtomicUsize>,
    }
    impl ComObject for DummyObj {
        fn refcount(&self) -> &AtomicU32 { &self.header.refcount }
    }
    impl Drop for DummyObj {
        fn drop(&mut self) { self.drops.fetch_add(1, Ordering::AcqRel); }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let raw = Box::into_raw(Box::new(DummyObj {
        header: ComHeader::new(&DUMMY_VTBL),
        drops: Arc::clone(&drops),
    }));
    // SAFETY: `raw` berasal dari `Box::into_raw` dan seluruh pointer uji valid.
    unsafe {
        assert_eq!(com_add_ref::<DummyObj>(core::ptr::null_mut()), 0);
        assert_eq!(com_release::<DummyObj>(core::ptr::null_mut()), 0);
        assert_eq!(com_query_interface(raw, &IID_DUMMY, core::ptr::null_mut(), &[IID_DUMMY]), E_POINTER);
        let mut out: *mut c_void = raw.cast();
        assert_eq!(com_query_interface(raw, core::ptr::null(), &mut out, &[IID_DUMMY]), E_INVALIDARG);
        assert!(out.is_null());
        assert_eq!(com_query_interface(raw, &IID_OTHER, &mut out, &[IID_DUMMY]), E_NOINTERFACE);
        assert!(out.is_null());
        assert_eq!(com_query_interface(raw, &IID_IUNKNOWN, &mut out, &[IID_DUMMY]), S_OK);
        assert_eq!(out, raw.cast::<c_void>());
        assert_eq!(com_query_interface(raw, &IID_DUMMY, &mut out, &[IID_DUMMY]), S_OK);
        assert_eq!(com_release(raw), 2);
        assert_eq!(com_release(raw), 1);
        assert_eq!(drops.load(Ordering::Acquire), 0);
        assert_eq!(com_release(raw), 0);
        assert_eq!(drops.load(Ordering::Acquire), 1);
    }
}

// crates/wayland-runner/src/win32/ole/tests.rs (Review Focus #2)
#[test]
fn com_drop_cleanups_and_dual_interface_clock2_release_preserve_lifetimes() {
    let mut enum_raw: *mut u8 = core::ptr::null_mut();
    assert_eq!(
        ole_co_create_instance(
            &CLSID_MMDEVICE_ENUMERATOR,
            core::ptr::null_mut(),
            1,
            &IID_IMMDEVICE_ENUMERATOR,
            &mut enum_raw,
        ),
        S_OK
    );
    let enumerator = enum_raw.cast::<MmDeviceEnumeratorObj>();
    // SAFETY: Vtable COM statis valid.
    unsafe {
        let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
        assert_eq!(((*(*enumerator).header.vtbl).get_default_audio_endpoint)(enumerator, 0, 0, &mut dev), S_OK);
        let mut client_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(((*(*dev).header.vtbl).activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw), S_OK);
        let client = client_raw.cast::<AudioClientObj>();
        let mut clk_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(((*(*client).header.vtbl).get_service)(client, &IID_IAUDIO_CLOCK, &mut clk_raw), S_OK);
        let clk = clk_raw.cast::<AudioClockObj>();
        let mut clk2_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(((*(*clk).header.vtbl).query_interface)(clk, &IID_IAUDIO_CLOCK2, &mut clk2_raw), S_OK);
        assert_eq!(clk2_raw.addr(), clk_raw.addr() + 16);
        // Lepas referensi client terlebih dulu: AudioClientObj tetap hidup sampai AudioClockObj di-drop.
        assert_eq!(((*(*client).header.vtbl).release)(client), 1);
        let clk2 = clk2_raw.cast::<AudioClock2SubObj>();
        let mut unk_back: *mut u8 = core::ptr::null_mut();
        assert_eq!(((*(*clk2).vtbl).query_interface)(clk2, &IID_IUNKNOWN, &mut unk_back), S_OK);
        assert_eq!(unk_back, clk_raw);
        assert_eq!(((*(*clk).header.vtbl).release)(clk), 2);
        assert_eq!(((*(*clk2).vtbl).release)(clk2), 1);
        assert_eq!(((*(*clk).header.vtbl).release)(clk), 0);
        assert_eq!(((*(*dev).header.vtbl).release)(dev), 0);
        assert_eq!(((*(*enumerator).header.vtbl).release)(enumerator), 0);
    }

    // HGlobalStream: verifikasi Write + Read + QI + final Release (memicu impl Drop)
    let mut stm: *mut core::ffi::c_void = core::ptr::null_mut();
    assert_eq!(hglobal_stream::ole_create_stream_on_hglobal(0, 1, &mut stm), 0);
    assert!(!stm.is_null());
    // SAFETY: `stm` adalah `HGlobalStream*` dengan `vtbl` di offset 0.
    unsafe {
        let vtbl = stm.cast::<*const hglobal_stream::IStreamVtbl>().read_unaligned();
        let mut written = 0u32;
        assert_eq!(((*vtbl).write)(stm, b"hello".as_ptr(), 5, &mut written), 0);
        assert_eq!(written, 5);
        assert_eq!(((*vtbl).release)(stm), 0);
    }
}
```
*(Ubah visibilitas `AudioClockObj`, `AudioClock2SubObj`, dan `IStreamVtbl` menjadi `pub(super)` agar test di `ole/tests.rs` mengakses vtable secara langsung; tambahkan pula asersi di `dinput8/tests.rs` pada `dinput8_sysmouse_exclusive_and_syskeyboard_state`: buat mouse eksklusif, `Acquire`, lalu langsung `dev_release` tanpa `Unacquire` dan verifikasi `MOUSE_EXCLUSIVE_COUNT` kembali ke 0 melalui `impl Drop for DirectInputDevice8Obj`.)*

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner -- win32::ole::com_base com_drop_cleanups --test-threads=1`
Expected: FAIL compile (`unresolved module com_base`).

- [ ] **Step 3: Implementasikan `crates/wayland-runner/src/win32/ole/com_base.rs` dan ekspor di `ole/mod.rs`**

- `ComHeader<V: 'static>`: `#[repr(C)]` dengan `vtbl: &'static V` (offset 0) dan `refcount: AtomicU32` (offset 8; total size 16, align 8).
- `com_add_ref`: null → `0`; selain itu `(*this).refcount().fetch_add(1, Ordering::Relaxed).saturating_add(1)`.
- `com_release`: null → `0`; `let prev = (*this).refcount().fetch_sub(1, Ordering::AcqRel); if prev == 1 { core::sync::atomic::fence(Ordering::Acquire); drop(Box::from_raw(this)); 0 } else { prev.saturating_sub(1) }`.
- `com_query_interface`: `ppv.is_null()` → `E_POINTER`; tulis `null_mut()` ke `ppv` (`write_unaligned`); `this.is_null() || riid.is_null()` → `E_INVALIDARG`; baca `req = riid.read_unaligned()`; bila `req == IID_IUNKNOWN || supported_iids.contains(&req)` → `com_add_ref(this)`, `ppv.write_unaligned(this.cast())`, `S_OK`; selain itu `E_NOINTERFACE`.
- `define_com_iunknown!`: bangkitkan 3 fungsi `extern "win64"` (`qi`, `add_ref`, `release`) dengan delegasi ke `com_query_interface`, `com_add_ref`, `com_release`.

- [ ] **Step 4: Pindahkan 4 cleanup khusus ke `impl Drop` terlebih dulu, lalu migrasikan seluruh 14 objek COM**

Urutan wajib (Review Focus #2):
1. Implementasikan `impl Drop` pada 4 tipe SEBELUM mengubah fungsi `Release`-nya:
   - `impl Drop for DirectInputDevice8Obj` (`dinput8/mod.rs`): panggil `self.release_exclusive_if_mouse();`.
   - `impl Drop for AudioClockObj` (`wasapi_services.rs`): panggil `let _ = ac_release(self.parent);`.
   - `impl Drop for AudioRenderClientObj` (`audio_render.rs`): panggil `let _ = ac_release(self.parent);`.
   - `impl Drop for HGlobalStream` (`hglobal_stream.rs`): ambil `st = self.state.get_mut()` (atau `lock().unwrap_or_else(|e| e.into_inner())`), bila `st.delete_on_release && st.hglobal != 0` bebaskan via `win64_heap_free`.
2. Migrasikan 10 objek single-interface ke `header: ComHeader<V>` + `impl ComObject` + `define_com_iunknown!`:
   - `wasapi.rs`: `MmDeviceEnumeratorObj`, `MmDeviceCollectionObj`, `PropertyStoreObj`, `AudioClientObj`.
   - `audio_render.rs`: `AudioRenderClientObj`.
   - `wasapi_services.rs`: `AudioSessionControlObj`, `SimpleAudioVolumeObj`, `AudioStreamVolumeObj`, `AudioSessionManagerObj`.
   - `dinput8/{mod,device}.rs`: `DirectInput8Obj`, `DirectInputDevice8Obj` (memakai lengan `raw_ptr` dan `GuidLayout::from_bytes(...)` untuk IID).
3. Migrasikan `HGlobalStream` (`hglobal_stream.rs`) ke `header: ComHeader<IStreamVtbl>` + `impl ComObject`: `stream_add_ref`/`stream_release` memanggil `com_add_ref`/`com_release`; `stream_qi` memanggil `com_query_interface` dan memetakan `E_POINTER` → `STG_E_INVALIDPOINTER` lalu `i32::from_ne_bytes`.
4. Migrasikan 2 objek dual-interface (`MmDeviceObj` di `wasapi.rs` & `AudioClockObj` di `wasapi_services.rs`):
   - Gunakan `header: ComHeader<V>` di offset 0; `endpoint_vtbl` dan `clock2_vtbl` kini di offset `16`.
   - Perbarui `const _: () = assert!(core::mem::offset_of!(AudioClockObj, clock2_vtbl) == 16);` dan tambahkan `const _: () = assert!(core::mem::offset_of!(MmDeviceObj, endpoint_vtbl) == 16);` serta perbarui komentar `// SAFETY:` offset.
   - `dev_add_ref`/`dev_release` dan `clock_add_ref`/`clock_release` mendelegasikan ke `com_add_ref`/`com_release`.
   - `dev_qi` dan `clock_qi` tetap mengembalikan pointer interior sub-vtable untuk `IID_IMMENDPOINT`/`IID_IAUDIO_CLOCK2`; `ep_*` dan `clock2_*` tetap mendelegasikan via `offset_of!` (JANGAN pernah memanggil `com_release` pada pointer interior!).
5. Perbarui akses `(*obj).vtbl` → `(*obj).header.vtbl` di `wasapi.rs` & `ole/tests.rs`.

- [ ] **Step 5: Verifikasi GREEN (Clippy + seluruh test `wayland-runner` + audit ukuran `wasapi.rs` & `wasapi_services.rs`)**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test -p wayland-runner -- --test-threads=1 && wc -l crates/wayland-runner/src/win32/ole/{com_base,wasapi,wasapi_services,audio_render,hglobal_stream}.rs crates/wayland-runner/src/win32/input_api/dinput8/{mod,device}.rs`
Expected: 0 warning Clippy, seluruh test `wayland-runner` PASS (termasuk `com_base` & Review Focus #2), serta `wasapi.rs` dan `wasapi_services.rs` menyusut nyata di bawah batas `<= 1.000` baris.

- [ ] **Step 6: Commit**

```bash
git add crates/wayland-runner/src/win32/ole/ crates/wayland-runner/src/win32/input_api/dinput8/
git commit -m "refactor(com): consolidate IUnknown boilerplate into com_base with Drop cleanups"
```

---

### Task 8: Higienis Kategori A6 — Bersihkan Seluruh Label Historis `wave*` di `crates/`

**Files:**
- Modify: Seluruh ~50 file `.rs` non-audio di `crates/` yang terdeteksi mengandung label historis `wave*` (`windows-runtime/src/symbols/*`, `windows-runtime/src/sync/device_namespace.rs`, `windows-runtime/src/core/unwind/mod.rs`, `windows-runtime/src/net_crypto/crt_helpers.rs`, `linux-host/src/{platform/seh_host.rs, runtime/image_loader.rs, win32/{advapi32,crypt32,kernel32,misc,msvcrt}/*}`, `wayland-runner/src/win32/{gdi32,ole,user32}/*`, `wayland-runner/tests/multiprocess_ipc.rs`, `executable-runner/tests/{e2e_cli_inspect,e2e_plugins_compat,e2e_process_ipc_net,e2e_runtime_core}.rs`).

**Interfaces:**
- Consumes: Semua perubahan Task 1–7.
- Produces: Nol kemunculan non-pengecualian `wave*` di seluruh `crates/`.

- [ ] **Step 1: Inventarisasi seluruh baris `wave*` non-audio di `crates/`**

Run: `rg -in 'wave' crates/ | rg -iv 'waveform|waveout|wavein|wave_format|wav_fmt'`
Catat daftar eksak baris yang harus dibersihkan vs baris pengecualian resmi Spec §4.1 A6:
- **WAJIB DIPERTAHANKAN (pengecualian resmi):**
  - Literal path menuju fixture pra-bangun: `fixtures/windows-m*/build/wave*.exe` (dan nama file salinannya saat uji disk override jika diperlukan).
  - Literal string marker output yang sudah terkompilasi di dalam biner fixture `.exe` pra-bangun: `"WAVE2A_DXVK_PREP_OK\n"`, `"PASS: wave3a-complete"` .. `"PASS: wave5c-complete"`, `"Wave4BProbe"`.
  - Istilah ABI audio resmi: `WAVEFORMATEX`, `WaveFormatExtensibleLayout`, `waveOut*`, `waveIn*`.
- **WAJIB DIBERSIHKAN:**
  - Seluruh komentar, doc comment, pesan panic/assert (`"missing ole32 wave5a symbol"`, `"Wave 4C"`, `"Wave 5A"`, dll.), nama temp dir (`win64_wave5a_fb_` → `win64_disk_override_`), nama konstanta/variabel/fungsi/test internal di `crates/`.

- [ ] **Step 2: Bersihkan seluruh kemunculan `wave*` non-pengecualian di `windows-runtime`, `linux-host`, `wayland-runner`, dan `executable-runner`**

Ganti nama/komentar secara deskriptif sesuai domain (mis. `crt_plugins`, `sdk_crypto`, `browser_gui`, `os_core`, `disk_override`, `ipc_probe`), tanpa mengubah path/marker biner fixture pra-bangun.

- [ ] **Step 3: Verifikasi audit grep `wave*` & `/home/budicuy/` dan jalankan seluruh test**

Run:
```bash
echo "=== CHECK /home/budicuy/ ===" && \
(rg -n '/home/budicuy/' crates/ || echo "CLEAN: 0 matches") && \
echo "=== CHECK NON-EXEMPT WAVE* ===" && \
(rg -in 'wave' crates/ | rg -iv 'waveform|waveout|wavein|wave_format|wav_fmt|fixtures/windows-m|wave2a_dxvk_prep_ok|pass: wave[0-9]|wave4bprobe|wave5a_plugins_ucrt_test\.exe' || echo "CLEAN: 0 matches") && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test --workspace --exclude wayland-runner && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: Kedua grep mencetak `CLEAN: 0 matches`, 0 warning Clippy, dan seluruh test workspace PASS.

- [ ] **Step 4: Commit**

```bash
git add crates/
git commit -m "chore: remove historical wave* labels from crates per AGENTS.md naming rules"
```

---

### Task 9: Gerbang Verifikasi Penuh Workspace, Ukuran File, & Live Smoke Check

**Files:**
- Verify only (tidak ada perubahan fitur baru; perbaiki jika ditemukan regresi/pelanggaran batas).

**Interfaces:**
- Consumes: Semua commit Task 1–8 di `.worktrees/wave-2`.
- Produces: Bukti verifikasi segar (Clippy, Miri, Full Workspace + Release E2E, File-Size Audit, Static Hygiene Audit, dan Live Smoke Test).

- [ ] **Step 1: Siapkan symlink file fixture di `.worktrees/wave-2` (tanpa mengotori `git status`) & build release `dolphin-shadow`**

Pastikan direktori `fixtures/windows-m{1..6}/build/` ada sebagai direktori nyata berisi symlink ke file fixture repo utama (sesuai pola `.gitignore` sehingga `git status -s` tetap kosong), lalu build binary release:

Run: `cargo build --release -p wayland-runner && git status -s`
Expected: Binary `target/release/dolphin-shadow` berhasil dibangun dan `git status -s` kosong.

- [ ] **Step 2: Jalankan gerbang penuh Clippy, Miri, dan seluruh test workspace (termasuk Release E2E 41 binary HSR & CEF)**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo test -p portable-executable -p windows-runtime -p linux-host && \
cargo test -p executable-runner && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: 0 warning Clippy, Miri 100% PASS, dan seluruh unit + E2E test PASS (termasuk `inspect_all_35_non_cef_plugins_and_main_exe_has_zero_os_missing`, `inspect_all_39_plugins_main_exe_and_browser_has_zero_os_missing`, `dinput8_ucrt_and_fallback_after_disk_pass_e2e`, `cef_modules_and_ordinals_pass_e2e`, `dxvk_inspect_reports_zero_non_graphics_missing`).

- [ ] **Step 3: Audit ukuran file (`<= 1.000` baris produksi pada semua file tersentuh Wave 2) & larangan lint**

Run:
```bash
echo "=== NO ALLOW / UNWRAP / EXPECT IN DIFF ===" && \
git diff 03e42c2..HEAD -- 'crates/**/*.rs' | rg '^\+.*(#!?\[allow\(|\.unwrap\(|\.expect\()' || echo "CLEAN" && \
echo "=== TOUCHED FILE LINE COUNTS (>1000 TOTAL CHECK) ===" && \
git diff --name-only --diff-filter=AM 03e42c2..HEAD -- 'crates/**/*.rs' | xargs -r wc -l | sort -n | tail -n 25
```
Expected: `CLEAN` untuk `#[allow]`/`.unwrap()`/`.expect()`, dan 0 file yang disentuh Wave 2 melewati hard cap `<= 1.000` baris produksi (catatan: `pointer_constraints.rs` pra-eksis >1.000 baris hanya memindahkan 1 doc comment dan jadwal pemecahannya di Wave 4).

- [ ] **Step 4: Live Smoke Test (`dx12_smoke.exe` + 0-byte `stderr` check + live game smoke jika tersedia)**

1. Jalankan `target/release/dolphin-shadow run fixtures/windows-m6/build/dx12_smoke.exe` (quiet vs `DEBUG_INFO=1`) dengan `WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 < /dev/null`:
   - Quiet: `PASS: dx12-smoke-present`, `stderr` 0 byte.
   - `DEBUG_INFO=1`: log diagnostik tercetak normal.
2. Jalankan verifikasi live smoke (ZZZ DX11 dengan `DXVK_HUD`, HSR DX11 dengan `DXVK_HUD`, WuWa DX11 dengan `DXVK_HUD` + WuWa DX12) menggunakan prefix sementara `/tmp/wave2_*` (tanpa menyentuh `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` atau shader cache GPU), verifikasi stabilitas WASAPI audio, DirectInput8, dan pemuatan PE DLL Wine 10.0, lalu bersihkan `/tmp/wave2_*` dan pastikan 0 proses orphan (`dolphin-shadow`/`exe`).
3. *(Catatan Kategori A1 root repo utama)*: Laporkan ke user status file untracked `.json` dan `scripts/__pycache__/` di root repo utama `Dolphin-Shadow/` agar dibersihkan saat integrasi/merge branch.
