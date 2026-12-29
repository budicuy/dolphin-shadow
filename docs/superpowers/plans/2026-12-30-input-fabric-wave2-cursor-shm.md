# Rencana Implementasi Wave 2: Kursor Hardware Kustom Game (`wl_shm` LRU Cache + GDI DIB Engine)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menampilkan kursor hardware kustom bawaan game (dari `CreateDIBSection`/`CreateBitmap` + `CreateIconIndirect` + `SetCursor`) secara tajam 1:1 pada skala HiDPI fraksional di Wayland melalui `wl_shm` 16-slot FNV-1a LRU cache, serta memetakan kursor sistem standar `LoadCursorA/W` ke `wp_cursor_shape_device_v1`.

**Architecture:** Konverter piksel kursor murni `#![no_std]` (`cursor_bitmap.rs` di `windows-runtime`, terverifikasi Miri) mengubah bitmap Win32 32bpp/24bpp/monokrom menjadi premultiplied `ARGB8888` lengkap dengan hash FNV-1a 64-bit dan perhitungan ukuran/hotspot logis `wp_viewport`. Di `wayland-runner`, `gdi_bitmap.rs` menyediakan store `HBITMAP`/`CreateDIBSection` berbasis `win64_heap_alloc`, `wayland_client.rs` mengelola `wl_shm` + 16-slot LRU `CursorSurfaceCache` (dengan `wl_buffer.release` dan fallback aman tanpa `wp_viewporter`/`wp_cursor_shape_v1`), dan `user32_api.rs` menghubungkan `CursorStore` snapshot-based sehingga `DeleteObject(hbmColor)` segera setelah `CreateIconIndirect` selalu aman.

**Tech Stack:** Rust (`#![no_std]` pada `windows-runtime` & `linux-host`, `std` hanya pada `wayland-runner`), Wayland `wl_shm`/`wl_shm_pool`/`wl_buffer`/`wp_viewporter`/`wp_cursor_shape_v1` via `dlopen` `libwayland-client.so.0`, Linux `memfd_create` + `ftruncate` + `mmap(MAP_SHARED)`.

**Spec:** [2026-12-30-universal-input-fabric-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-universal-input-fabric-design.md) (§5.1, §6.2.1–§6.2.3, §8)

## Global Constraints

- Arsitektur 100% *clean-room* buatan sendiri dari spesifikasi publik Win32/Wayland XML/Linux UAPI; **nol komponen atau tambalan dari lapisan kompatibilitas eksternal mana pun**.
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]`, nol `std`, nol `libc`, nol dependency crate baru, nol `.unwrap()`/`.expect()`.
- `dead_code = "deny"`, nol `#[allow(...)]` / `#![allow(...)]` di seluruh kode baru.
- Header baris 1 wajib persis: `// Copyright (c) budicuy by dolphin developer 2026`; nol kata merek terlarang di luar baris 1.
- Seluruh struct ABI Windows x64 dan Wayland wajib `#[repr(C)]` fixed-width dengan `const _: () = assert!(size_of::<...>() == ...)` dan `offset_of!`.
- Setiap blok `unsafe` baru wajib memiliki komentar `// SAFETY:`.
- Seluruh fungsi/struct/konstanta publik baru memiliki dokumentasi kernel-doc (`/// nama - ringkasan.`, `# Parameters`, `# Returns`, `# Errors`, `# Context`).
- Urutan lock ketat (§5.1): `USER32_STATE -> GDI_BITMAP_TABLE` (tidak pernah sebaliknya); nol lock ditahan saat callback `WndProc` guest atau `display_flush`/blocking.
- Modul baru di `windows-runtime` wajib lulus `cargo +nightly miri test -p windows-runtime`.
- Jangan mengganggu/mematikan sesi `StarRail.exe` Round 48 (PID `1286543`) yang masih dimainkan pengguna sebelum pengguna siap restart untuk uji live Wave 2.

## Review Focus

1. **Kursor 32bpp BGRA dengan alpha seluruhnya `0` tapi RGB non-nol + `hbmMask` 1bpp:** format umum game Unity/Win32 lama — konverter wajib mendeteksi kasus *all-zero-alpha* dan memakai bit inverse `hbmMask` AND-mask (`0` = opak `0xFF`, `1` = transparan `0x00`) sebelum premultiply (diuji di Task 1).
2. **Dimensi atau offset invalid/overflow pada `CreateDIBSection` dan `convert_icon_to_argb8888`:** `width == 0`, `height == 0`, `> 256×256` (kursor), `biHeight` negatif (*top-down*), `width * height * 4` overflow `usize`, atau `biBitCount` tak didukung — wajib mengembalikan `None`/`0` tanpa panic, UB, atau alokasi berlebihan (diuji di Task 1 & Task 2).
3. **`DeleteObject(hbmColor)` segera setelah `CreateIconIndirect`:** karena `CursorStore` menyimpan salinan piksel ARGB8888 hasil konversi (bukan pointer mentah ke bitmap GDI), penghapusan bitmap asal tidak boleh memicu *use-after-free* dan `GetIconInfo`/`SetCursor` tetap valid (diuji di Task 4).
4. **Eviksi LRU 16-slot saat `> 16` kursor berbeda aktif bersamaan dengan `in_use_by_compositor = true`:** cache wajib memprioritaskan eviksi entri `!in_use_by_compositor` dan tetap membersihkan `wl_buffer`/`wl_shm_pool`/`munmap`/`close(memfd)` tanpa membocorkan FD saat eviksi maupun `Drop` (diuji di Task 3).
5. **Skala HiDPI fraksional (`1.25×` / `scale_120 = 150`, `1.5×` / `scale_120 = 180`, `2.0×` / `scale_120 = 240`) & fallback tanpa `wp_viewporter`/`wp_cursor_shape_v1`:** perhitungan ukuran & hotspot logis tidak boleh menjadi `0`, dan saat `wp_viewporter`/`wp_cursor_shape_v1` tidak tersedia tidak boleh mengirim request ke proxy null (diuji di Task 1 & Task 3).

---

### Peta File

- **Buat:** `crates/windows-runtime/src/cursor_bitmap.rs` — Struct ABI `BitmapInfoHeaderLayout`/`IconInfoLayout`/`BitmapObjectLayout`, konverter premultiplied `ARGB8888`, hash FNV-1a 64-bit, dan matematika ukuran/hotspot logis kursor.
- **Ubah:** `crates/windows-runtime/src/lib.rs` — Export modul `cursor_bitmap` beserta tipe publik utamanya.
- **Ubah:** `crates/linux-host/src/syscall.rs` — Tambah `pub const MAP_SHARED: i32 = 0x01;` untuk pemetaan `wl_shm`.
- **Buat:** `crates/wayland-runner/src/gdi_bitmap.rs` — Store `HBITMAP`/`CreateDIBSection` (maks 4096 bitmap aktif) memakai `win64_heap_alloc`/`win64_heap_free`, mendukung `CreateDIBSection`, `CreateBitmap`, `CreateCompatibleBitmap`, `GetObjectW`, `GetDIBits`, `SetDIBits`, `DeleteObject`.
- **Ubah:** `crates/wayland-runner/src/gdi32_api.rs` — Sambungkan `CreateBitmap`, `CreateDIBSection`, dan `DeleteObject` ke `gdi_bitmap.rs`.
- **Ubah:** `crates/wayland-runner/src/gdi32_wave5b.rs` — Sambungkan `CreateCompatibleBitmap`, `GetDIBits`, `SetDIBits`, dan cek `gdi_bitmap::get_object_w` lebih dulu di `GetObjectW` (mempertahankan perilaku `LOGFONTW` untuk handle font).
- **Ubah:** `crates/wayland-runner/src/wayland_protocol.rs` — Tambah konstanta opcode `wl_shm`/`wl_shm_pool`/`wl_buffer`/`wl_surface` (`attach`, `damage_buffer`, `set_buffer_scale`), `WL_SHM_FORMAT_ARGB8888`, `WlBufferListener` (`release`), `ShmInterfaces`, serta konstanta enum `wp_cursor_shape_device_v1.shape`.
- **Ubah:** `crates/wayland-runner/src/wayland_client.rs` — Bind global `wl_shm`, buat `cursor_surface` (+ `cursor_viewport` bila `wp_viewporter` tersedia), kelola `CursorSurfaceCache` (16-slot FNV-1a LRU berbasis `memfd_create` + `MAP_SHARED`), metode `set_custom_cursor_argb8888` & `set_system_cursor_shape`, serta cleanup penuh pada `Drop`.
- **Ubah:** `crates/wayland-runner/src/user32_api.rs` & `crates/wayland-runner/src/user32_wave5b.rs` — `CursorStore` snapshot-based untuk `CreateIconIndirect`, `GetIconInfo`, `DestroyIcon`/`DestroyCursor`, `LoadCursorA/W` (`IDC_*`), dan `SetCursor`.
- **Ubah:** `crates/wayland-runner/src/main.rs` — Daftarkan `mod gdi_bitmap;`.

---

### Task 1: Konverter Bitmap Kursor `#![no_std]` (`crates/windows-runtime/src/cursor_bitmap.rs`)

**Files:**
- Create: `crates/windows-runtime/src/cursor_bitmap.rs`
- Modify: `crates/windows-runtime/src/lib.rs`

**Interfaces:**
- Consumes: `alloc::vec::Vec` (tersedia di `windows-runtime` `#![no_std]` dengan `extern crate alloc;`).
- Produces:
  - `pub const MAX_CURSOR_DIM: u32 = 256;`
  - `pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;`
  - `pub struct BitmapInfoHeaderLayout` (`40 byte`, `#[repr(C)]`)
  - `pub struct IconInfoLayout` (`32 byte`, `#[repr(C)]`, offset `hbm_mask = 16`, `hbm_color = 24`)
  - `pub struct BitmapObjectLayout` (`32 byte`, `#[repr(C)]`, offset `bm_bits = 24`)
  - `pub struct RawBitmapView<'a>` (`width: u32`, `height: i32`, `bit_count: u16`, `stride_bytes: usize`, `pixels: &'a [u8]`)
  - `pub struct ConvertedCursor` (`width: u32`, `height: u32`, `hotspot_x: u32`, `hotspot_y: u32`, `hash_fnv1a: u64`, `pixels_argb8888: Vec<u8>`)
  - `pub fn premultiply_bgra_to_argb8888(b: u8, g: u8, r: u8, a: u8) -> [u8; 4]` (mengembalikan byte little-endian `[B', G', R', A]`)
  - `pub fn fnv1a_cursor_hash(width: u32, height: u32, hx: u32, hy: u32, pixels: &[u8]) -> u64`
  - `pub fn compute_cursor_logical_size(phys_w: u32, phys_h: u32, hx: u32, hy: u32, scale_120: u32) -> (i32, i32, i32, i32)`
  - `pub fn convert_icon_to_argb8888(hotspot_x: u32, hotspot_y: u32, color: Option<RawBitmapView<'_>>, mask: Option<RawBitmapView<'_>>) -> Option<ConvertedCursor>`

- [ ] **Step 1: Tulis unit test yang gagal di `crates/windows-runtime/src/cursor_bitmap.rs`**

Uji seluruh skenario berikut:
1. `cursor_bitmap_abi_sizes_match_win64_sdk`: assert compile-time `size_of` (`40`, `32`, `32`) dan `offset_of!` sesuai spesifikasi.
2. `cursor_bitmap_premultiply_and_32bpp_top_down_bottom_up`:
   - `premultiply_bgra_to_argb8888(128, 255, 64, 128)` → `[64, 128, 32, 128]` (pembulatan `(ch * a + 127) / 255`).
   - `color` 2×2 32bpp *bottom-up* (`height = 2`) dan *top-down* (`height = -2`) memetakan baris atas ke baris 0 pada `pixels_argb8888`, serta `hash_fnv1a` berubah bila hotspot berubah.
3. `cursor_bitmap_32bpp_all_zero_alpha_falls_back_to_and_mask` *(Review Focus #1)*:
   - `color` 2×1 32bpp berisi `[0x00, 0x00, 0xFF, 0x00]` dan `[0xFF, 0x00, 0x00, 0x00]` (semua alpha `0`, RGB non-nol) + `mask` 1bpp `0b0100_0000` (piksel 0 mask=0 → opak `0xFF`, piksel 1 mask=1 → transparan `0x00`). Pastikan piksel 0 menjadi `[0x00, 0x00, 0xFF, 0xFF]` dan piksel 1 menjadi `[0, 0, 0, 0]`.
4. `cursor_bitmap_24bpp_and_monochrome_and_hotspot_clamp`:
   - `color` 24bpp + 1bpp AND-mask menghasilkan alpha benar.
   - `color = None`, `mask` tinggi `2*H` (AND+XOR): `(AND=0, XOR=0)` → hitam opak `[0,0,0,255]`, `(AND=0, XOR=1)` → putih opak `[255,255,255,255]`, `(AND=1, XOR=0)` → transparan `[0,0,0,0]`, `(AND=1, XOR=1)` → inversi hitam/kontras opak `[0,0,0,255]`.
   - `hotspot_x = 999`, `hotspot_y = 999` pada kursor `2×2` ter-clamp ke `(1, 1)`.
5. `cursor_bitmap_rejects_zero_oversized_and_truncated_buffers` *(Review Focus #2)*:
   - `width = 0`, `height = 0`, `width = 257`, `height = -257`, `bit_count = 16`, `color = None && mask = None`, serta slice `pixels` terlalu pendek seluruhnya mengembalikan `None`.
6. `cursor_bitmap_logical_size_handles_fractional_hidpi_and_zero_scale` *(Review Focus #5)*:
   - `(32, 32, 4, 8)` pada `scale_120 = 150` (`1.25×`) → `(26, 26, 3, 6)`.
   - `(32, 32, 0, 0)` pada `scale_120 = 180` (`1.5×`) → `(21, 21, 0, 0)`.
   - `(1, 1, 0, 0)` pada `scale_120 = 240` (`2.0×`) → `(1, 1, 0, 0)` (tidak pernah `0`).
   - `scale_120 = 0` diperlakukan aman sebagai `120` (1.0×).

- [ ] **Step 2: Jalankan test untuk memastikan RED**

Run: `cargo test -p windows-runtime cursor_bitmap::`
Expected: FAIL (modul `cursor_bitmap` belum ada).

- [ ] **Step 3: Implementasikan `crates/windows-runtime/src/cursor_bitmap.rs` dan export di `crates/windows-runtime/src/lib.rs`**

Detail algoritma yang wajib tepat:
- `premultiply_bgra_to_argb8888`: rumus integer murni `((u16::from(ch) * u16::from(a) + 127) / 255) as u8`.
- `read_mask_bit(mask, x, row)`: bit MSB-first `(mask_byte >> (7 - (x & 7))) & 1`, menghormati `height > 0` (*bottom-up*) vs `height < 0` (*top-down*).
- `fnv1a_cursor_hash`: offset basis `0xcbf2_9ce4_8422_2325`, prime `0x0000_0100_0000_01b3`, hashing `width.to_le_bytes()`, `height.to_le_bytes()`, `hx.to_le_bytes()`, `hy.to_le_bytes()`, lalu seluruh `pixels`.
- `compute_cursor_logical_size`: gunakan `u64` untuk mencegah overflow `val * 120 + half`, `logical_w`/`logical_h` minimal `1`, `hx_log`/`hy_log` ter-clamp ke `0..logical_w` / `0..logical_h`.
- Tambahkan `const _: () = assert!(...)` untuk `size_of` dan `offset_of!` ketiga struct ABI (`BitmapInfoHeaderLayout`, `IconInfoLayout`, `BitmapObjectLayout`).
- Pastikan nol `unsafe`, nol `.unwrap()`/`.expect()`, nol `std`.

- [ ] **Step 4: Jalankan unit test, Miri, dan clippy `windows-runtime`**

Run: `cargo test -p windows-runtime cursor_bitmap:: && cargo +nightly miri test -p windows-runtime -- cursor_bitmap:: && cargo clippy -p windows-runtime --all-targets -- -D warnings`
Expected: semua test & Miri PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/src/cursor_bitmap.rs crates/windows-runtime/src/lib.rs
git commit -m "feat(windows-runtime): add #![no_std] cursor bitmap converter and FNV-1a hash"
```

---

### Task 2: GDI Bitmap & DIB Store (`crates/wayland-runner/src/gdi_bitmap.rs`)

**Files:**
- Create: `crates/wayland-runner/src/gdi_bitmap.rs`
- Modify: `crates/wayland-runner/src/gdi32_api.rs`
- Modify: `crates/wayland-runner/src/gdi32_wave5b.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `windows_runtime::cursor_bitmap::{BitmapInfoHeaderLayout, BitmapObjectLayout}`, `linux_host::win64_api::{win64_heap_alloc, win64_heap_free}`, `linux_host::Handle::PROCESS_HEAP_HANDLE`.
- Produces:
  - `pub const HBITMAP_BASE: u64 = 0x0060_0001;`
  - `pub const MAX_GDI_BITMAPS: usize = 4096;`
  - `pub const MAX_BITMAP_DIM: u32 = 4096;`
  - `pub struct BitmapSnapshot` (`width: u32`, `height: i32`, `bit_count: u16`, `stride_bytes: usize`, `pixels: Vec<u8>`)
  - `pub fn snapshot_bitmap(hbm: u64) -> Option<BitmapSnapshot>` (menyalin piksel keluar dari lock agar `CursorStore` tidak menahan mutex `GDI_BITMAP_TABLE` atau pointer mentah)
  - `pub fn create_dib_section(hdc: u64, pbmi: *const u8, usage: u32, ppv_bits: *mut *mut u8, hsection: u64, offset: u32) -> u64`
  - `pub fn create_bitmap(width: i32, height: i32, planes: u32, bpp: u32, bits: *const u8) -> u64`
  - `pub fn create_compatible_bitmap(hdc: u64, width: i32, height: i32) -> u64`
  - `pub fn get_object_w(hgdiobj: u64, cb_buffer: i32, lpv_object: *mut u8) -> Option<i32>` (`None` bila bukan handle `HBITMAP` terdaftar sehingga `gdi32_wave5b::gdi_get_object_w` meneruskan ke `font_table`)
  - `pub fn get_dibits(hdc: u64, hbm: u64, start: u32, lines: u32, lpv_bits: *mut u8, lpbmi: *mut u8, usage: u32) -> i32`
  - `pub fn set_dibits(hdc: u64, hbm: u64, start: u32, lines: u32, lpv_bits: *const u8, lpbmi: *const u8, usage: u32) -> i32`
  - `pub fn delete_object(hobj: u64) -> Option<i32>` (`Some(1)` jika `HBITMAP` ditemukan & dibebaskan, `None` untuk objek GDI lain)

- [ ] **Step 1: Tulis unit test yang gagal di `crates/wayland-runner/src/gdi_bitmap.rs`**

Uji:
1. `gdi_bitmap_create_dib_section_allocates_guest_writable_bits_and_snapshots`: buat DIB 32bpp `4×4` *top-down* (`biHeight = -4`), tulis pola BGRA langsung melalui `*ppv_bits`, verifikasi `snapshot_bitmap(hbm)` mengembalikan byte persis sama, `get_object_w(hbm, 32, &mut obj)` mengisi `BitmapObjectLayout` (`bm_width=4, bm_height=4, bm_bits_pixel=32, bm_bits=*ppv_bits`), lalu `delete_object(hbm) == Some(1)` dan `snapshot_bitmap(hbm).is_none()`.
2. `gdi_bitmap_create_bitmap_1bpp_mask_and_get_set_dibits_round_trip`: buat bitmap 1bpp `16×4` dengan pola mask, baca lewat `get_dibits`, ubah lewat `set_dibits`, dan pastikan `snapshot_bitmap` cocok.
3. `gdi_bitmap_rejects_invalid_and_overflowing_dib_dimensions` *(Review Focus #2)*: `pbmi == null`, `biWidth = 0`, `biWidth = -1`, `biHeight = i32::MIN`, `biWidth = 5000`, `biBitCount = 12` semuanya mengembalikan `0` dan menuliskan `*ppv_bits = null` bila non-null.
4. `gdi_bitmap_delete_object_double_free_safe_and_non_bitmap_returns_none`: `delete_object` kedua mengembalikan `Some(0)` atau `None`, dan `get_object_w` untuk handle font lama (`0x0003_0001`) tetap mengembalikan `None` (tidak menimpa `LOGFONTW`).
5. `gdi_bitmap_symbol_wiring_in_gdi32`: verifikasi `gdi32_api::resolve_gdi32_symbol` untuk `CreateDIBSection`, `CreateBitmap`, `CreateCompatibleBitmap`, `GetObjectW`, `GetDIBits`, `SetDIBits`, `DeleteObject` mengarah ke handler nyata (bukan `gdi_stub_*`).

- [ ] **Step 2: Jalankan test untuk memastikan RED**

Run: `cargo test -p wayland-runner -- gdi_bitmap::`
Expected: FAIL (modul `gdi_bitmap` belum ada).

- [ ] **Step 3: Implementasikan `gdi_bitmap.rs` dan sambungkan ke `gdi32_api.rs`, `gdi32_wave5b.rs`, `main.rs`**

Detail kunci:
- Stride baris DIB Win32: `((u64::from(w) * u64::from(bpp) + 31) / 32) * 4` (dibulatkan ke kelipatan 4 byte); gunakan `checked_mul` untuk `total_bytes = stride * abs_h`.
- `CreateDIBSection` mengalokasikan buffer memakai `win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 0x0000_0008 /* HEAP_ZERO_MEMORY */, total_bytes)` agar guest PE bisa menulis langsung ke `*ppv_bits` dan aman dibaca host (memakai `is_dib_section: true`, dibebaskan via `win64_heap_free` saat `DeleteObject`).
- `CreateBitmap` menyimpan buffer `Vec<u8>` (ter-zero saat `bits.is_null()`, atau menyalin dari `bits` dengan konversi stride `WORD`-aligned 2-byte ke `DWORD`-aligned 4-byte bila berbeda).
- Saat `table.len() >= MAX_GDI_BITMAPS`, tolak pembuatan baru (mengembalikan `0`) dengan aman — jangan menggusur bitmap hidup yang masih mungkin dipegang pointer `*ppv_bits`-nya oleh kode guest.
- Hapus stub `gdi_stub_create_bitmap`, `gdi_stub_create_dib`, `gdi_5b_stub_039`, `gdi_5b_stub_078`.
- Di `gdi32_api::gdi32_delete_object`: panggil `gdi_bitmap::delete_object(obj).unwrap_or(1)`.
- Di `gdi32_wave5b::gdi_get_object_w`: panggil `if let Some(n) = crate::gdi_bitmap::get_object_w(hgdiobj, cb_buffer, lpv_object) { return n; }` di awal sebelum jalur `font_table`.
- Di `gdi32_api::gdi32_get_object_type`? Tidak perlu diubah di luar cakupan Wave 2.

- [ ] **Step 4: Jalankan test dan clippy**

Run: `cargo test -p wayland-runner -- gdi_bitmap:: gdi32_api:: gdi32_wave5b:: --test-threads=1 && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Expected: seluruh test PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/wayland-runner/src/gdi_bitmap.rs crates/wayland-runner/src/gdi32_api.rs crates/wayland-runner/src/gdi32_wave5b.rs crates/wayland-runner/src/main.rs
git commit -m "feat(gdi32): implement real DIB/bitmap store for CreateDIBSection, CreateBitmap, GetObjectW, and Get/SetDIBits"
```

---

### Task 3: Protokol `wl_shm` + `CursorSurfaceCache` 16-Slot LRU (`wayland_protocol.rs`, `wayland_client.rs`, `syscall.rs`)

**Files:**
- Modify: `crates/linux-host/src/syscall.rs` (tambah `pub const MAP_SHARED: i32 = 0x01;`)
- Modify: `crates/wayland-runner/src/wayland_protocol.rs`
- Modify: `crates/wayland-runner/src/wayland_client.rs`

**Interfaces:**
- Consumes: `windows_runtime::cursor_bitmap::{WL_SHM_FORMAT_ARGB8888, compute_cursor_logical_size}`, `linux_host::syscall::{MAP_SHARED, MFD_CLOEXEC, PROT_READ, PROT_WRITE, sys_close, sys_ftruncate, sys_memfd_create, sys_mmap, sys_munmap}`.
- Produces:
  - Di `wayland_protocol.rs`:
    - `WL_SHM_CREATE_POOL = 0`, `WL_SHM_RELEASE = 1`, `WL_SHM_POOL_CREATE_BUFFER = 0`, `WL_SHM_POOL_DESTROY = 1`, `WL_BUFFER_DESTROY = 0`, `WL_SURFACE_ATTACH = 1`, `WL_SURFACE_DAMAGE = 2`, `WL_SURFACE_SET_BUFFER_SCALE = 8`, `WL_SURFACE_DAMAGE_BUFFER = 9`.
    - `WP_CURSOR_SHAPE_*` konstanta untuk `DEFAULT (1)`, `HELP (3)`, `POINTER (4)`, `PROGRESS (5)`, `WAIT (6)`, `CROSSHAIR (8)`, `TEXT (9)`, `NOT_ALLOWED (15)`, `EW_RESIZE (26)`, `NS_RESIZE (27)`, `NESW_RESIZE (28)`, `NWSE_RESIZE (29)`, `ALL_SCROLL (32)`.
    - `#[repr(C)] pub struct WlBufferListener { pub release: unsafe extern "C" fn(*mut c_void, *mut c_void) }` (`8 byte` assert).
    - `pub struct ShmInterfaces { pub shm: *const WlInterface, pub shm_pool: *const WlInterface, pub buffer: *const WlInterface }` (`dlsym` dari `libwayland-client.so.0`: `wl_shm_interface`, `wl_shm_pool_interface`, `wl_buffer_interface`).
  - Di `wayland_client.rs`:
    - `pub const CURSOR_CACHE_CAPACITY: usize = 16;`
    - `pub fn set_custom_cursor_argb8888(&mut self, hash: u64, width: u32, height: u32, hotspot_x: u32, hotspot_y: u32, pixels_argb8888: &[u8], active_scale_120: u32)`
    - `pub fn set_system_cursor_shape(&mut self, shape: u32)`
    - `pub fn set_cursor_hidden(&mut self, hidden: bool)` (mempertahankan kontrak Wave 1; saat `hidden == false` memulihkan kursor aktif terakhir — kustom `wl_shm` atau sistem `wp_cursor_shape_v1`).

- [ ] **Step 1: Tulis unit test yang gagal di `wayland_protocol.rs` dan `wayland_client.rs`**

1. `wayland_protocol_shm_interfaces_and_cursor_shapes_match_xml`: assert `size_of::<WlBufferListener>() == 8`, konstanta opcode `wl_shm`/`wl_shm_pool`/`wl_buffer`/`wl_surface` cocok dengan `wayland.xml`, dan `WP_CURSOR_SHAPE_*` cocok dengan `cursor-shape-v1.xml`.
2. `wayland_client_cursor_lru_hit_and_eviction_prefers_released_slots` *(Review Focus #4)*:
   - Menggunakan `CursorLruTable` (logika murni di dalam `wayland_client.rs` yang diuji tanpa socket live atau dengan mock destructor): masukkan 16 entri dengan hash unik, tandai slot tertua (`#0`) `in_use = true`, slot `#1` `in_use = false`. Akses `#2` (memperbarui LRU), masukkan entri `#17`: pastikan yang dieviksi adalah `#1` (bukan `#0` yang masih dipakai compositor!), dan `drop_count` bertambah tepat `1`.
   - Test hit: lookup hash yang sama menghasilkan hit tanpa alokasi baru dan menggeser posisi ke MRU.
3. `wayland_client_cursor_commit_plan_handles_viewporter_and_fallback` *(Review Focus #5)*:
   - Dengan `has_viewporter = true` dan `scale_120 = 150` (`1.25×`): `attach` + `damage_buffer` + `wp_viewport.set_destination(logical_w, logical_h)` + `commit` + `wl_pointer.set_cursor(serial, surf, hx_log, hy_log)`.
   - Dengan `has_viewporter = false`: tidak ada panggilan `wp_viewport`, fallback `logical = physical` (`set_buffer_scale(1)` bila perlu).
   - Dengan `cursor_shape_device == null`: `set_system_cursor_shape` aman (no-op tanpa dereferensi null).
4. `wayland_client_shm_cursor_pool_round_trip_no_fd_leak` (memverifikasi `create_shm_cursor_backing(w, h, pixels)` membuat `memfd`, memetakan `MAP_SHARED`, menyalin byte persis, lalu `Drop` me-`munmap` & `close` tanpa errno).

- [ ] **Step 2: Jalankan test untuk memastikan RED**

Run: `cargo test -p wayland-runner -- wayland_protocol_shm wayland_client_cursor_lru wayland_client_cursor_commit_plan wayland_client_shm_cursor_pool`
Expected: FAIL (konstanta dan struktur belum ada).

- [ ] **Step 3: Implementasikan `MAP_SHARED`, protokol `wl_shm`, `CursorSurfaceCache`, dan integrasi `WaylandConnection`**

Detail kunci:
- `wl_shm` di-bind pada `on_registry_global` dengan `version.min(2)` (kompatibel v1..v3).
- `ensure_cursor_surface(globals)` membuat `cursor_surface` via `wl_compositor.create_surface` (dan `cursor_viewport` via `wp_viewporter.get_viewport` jika `globals.viewporter` non-null).
- `CursorShmEntry` menyimpan `hash: u64`, `width: u32`, `height: u32`, `memfd: c_int`, `mmap_ptr: NonNull<u8>`, `mmap_len: NonZeroUsize`, `pool: *mut c_void`, `buffer: *mut c_void`, `in_use: Box<AtomicBool>`, `last_used_seq: u64`.
- Callback `on_buffer_release(data, _buf)` membersihkan `AtomicBool` (`store(false, Ordering::Release)`). Pastikan `Box<AtomicBool>` hanya di-drop **setelah** `wl_buffer.destroy` dipanggil!
- Pada `Drop for WaylandConnection`: hancurkan semua entri `CursorSurfaceCache` (`wl_buffer.destroy` → `wl_shm_pool.destroy` → `munmap` → `close(memfd)` → drop `Box<AtomicBool>`), lalu `cursor_viewport.destroy`, `cursor_surface.destroy`, dan `wl_shm.release`/`wl_proxy_destroy`.
- `apply_wayland_cursor_visibility`: saat `globals.cursor_hidden == true` tetap `wl_pointer.set_cursor(serial, NULL, 0, 0)`. Saat `globals.cursor_hidden == false`, jika ada kursor kustom aktif (`active_custom_cursor`), pasang ulang via `cursor_surface`; jika tidak, pakai `wp_cursor_shape_device_v1.set_shape(serial, active_shape)`.

- [ ] **Step 4: Jalankan test dan clippy**

Run: `cargo test -p wayland-runner -- wayland_protocol:: wayland_client:: --test-threads=1 && cargo clippy -p linux-host --all-targets -- -D warnings && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Expected: PASS; perhatikan untuk `linux-host` hanya pastikan **file yang disentuh (`syscall.rs`)** bebas warning baru (laporkan bila ada warning pre-existing di file lain `linux-host`).

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/linux-host/src/syscall.rs crates/wayland-runner/src/wayland_protocol.rs crates/wayland-runner/src/wayland_client.rs
git commit -m "feat(wayland): add wl_shm protocol bindings and 16-slot LRU hardware cursor cache"
```

---

### Task 4: `CursorStore` Snapshot & Integrasi `user32_api.rs` + `user32_wave5b.rs`

**Files:**
- Modify: `crates/wayland-runner/src/user32_api.rs`
- Modify: `crates/wayland-runner/src/user32_wave5b.rs`

**Interfaces:**
- Consumes: `windows_runtime::cursor_bitmap::{IconInfoLayout, ConvertedCursor, convert_icon_to_argb8888, RawBitmapView}`, `crate::gdi_bitmap::snapshot_bitmap`, `WaylandConnection::{set_custom_cursor_argb8888, set_system_cursor_shape}`, `wayland_protocol::WP_CURSOR_SHAPE_*`.
- Produces:
  - `CursorRecord` internal di `user32_api.rs`: `System(u32 /* shape */)` | `Custom(ConvertedCursor)`.
  - `user32_load_cursor_w(hinst, cursor_name) -> u64`: memetakan `IDC_ARROW (32512)`, `IDC_IBEAM (32513)`, `IDC_WAIT (32514)`, `IDC_CROSS (32515)`, `IDC_SIZENWSE (32642)`, `IDC_SIZENESW (32643)`, `IDC_SIZEWE (32644)`, `IDC_SIZENS (32645)`, `IDC_SIZEALL (32646)`, `IDC_NO (32648)`, `IDC_HAND (32649)`, `IDC_APPSTARTING (32650)`, `IDC_HELP (32651)` ke handle deterministik `DEFAULT_CURSOR_HANDLE + idx` yang tercatat di `cursor_store` (selain itu fallback `DEFAULT_CURSOR_HANDLE`).
  - `user32_create_icon_indirect(piconinfo: *const u8) -> u64`: membaca `IconInfoLayout` (32 byte), melakukan `snapshot_bitmap` (setelah melepas atau mematuhi urutan lock `USER32_STATE -> GDI_BITMAP_TABLE`), memanggil `convert_icon_to_argb8888`, menyimpan `CursorRecord::Custom(converted)` di `cursor_store`.
  - `pub(crate) extern "win64" fn user32_get_icon_info(hicon: u64, piconinfo: *mut u8) -> i32`: mengisi `IconInfoLayout` (`f_icon = 0` untuk kursor, `x_hotspot`, `y_hotspot`, `hbm_color`/`hbm_mask` dummy valid atau `0` jika belum diminta) dan disambungkan dari `user32_wave5b.rs`.
  - `user32_destroy_icon(hicon: u64) -> i32` & `DestroyCursor`: menghapus kursor kustom dari `cursor_store` (handle sistem tidak dihapus), dan bila handle yang dihapus == `current_cursor`, reset ke `DEFAULT_CURSOR_HANDLE` + sinkronkan ke Wayland.
  - `user32_set_cursor(hcursor: u64) -> u64`: mendorong kursor kustom (`wl_shm`) atau sistem (`wp_cursor_shape_v1`) ke `WaylandConnection` hanya bila cursor benar-benar berubah atau visibilitas berubah.

- [ ] **Step 1: Tulis unit test yang gagal di `crates/wayland-runner/src/user32_api.rs`**

1. `user32_create_icon_indirect_survives_immediate_delete_object` *(Review Focus #3)*:
   - Buat DIB 32bpp `4×4` lewat `gdi_bitmap::create_dib_section`, isi piksel merah opak `[0, 0, 255, 255]`, panggil `user32_create_icon_indirect(&icon_info)`, lalu **langsung** panggil `gdi_bitmap::delete_object(hbm_color)`.
   - Pastikan `user32_get_icon_info(hcur, &mut out)` masih mengembalikan `1` dengan hotspot asli, dan `cursor_store` masih memiliki snapshot piksel premultiplied `[0, 0, 255, 255]` (`hash_fnv1a != 0`).
   - Panggil `user32_set_cursor(hcur)` lalu `user32_destroy_icon(hcur)` → `user32_get_cursor()` kembali ke `DEFAULT_CURSOR_HANDLE` dan `user32_get_icon_info(hcur, &mut out)` mengembalikan `0`.
2. `user32_load_cursor_maps_standard_idc_shapes_and_resolves_get_icon_info`:
   - Uji `IDC_ARROW (32512)`, `IDC_IBEAM (32513)`, `IDC_HAND (32649)`, `IDC_WAIT (32514)`, `IDC_CROSS (32515)` menghasilkan handle unik non-nol yang memetakan tepat ke `WP_CURSOR_SHAPE_DEFAULT`/`TEXT`/`POINTER`/`WAIT`/`CROSSHAIR`.
   - Verifikasi `resolve_user32_symbol(SymbolLookup::Name("GetIconInfo"))` mengarah ke `user32_get_icon_info` (bukan `u32_5b_stub_052`).
3. `user32_create_icon_indirect_rejects_null_and_invalid_bitmaps`: `null` dan bitmap tak terdaftar mengembalikan `0` tanpa panic.

- [ ] **Step 2: Jalankan test untuk memastikan RED**

Run: `cargo test -p wayland-runner -- user32_create_icon_indirect_survives user32_load_cursor_maps_standard user32_create_icon_indirect_rejects --test-threads=1`
Expected: FAIL (`CreateIconIndirect` belum menyimpan snapshot, `GetIconInfo` masih stub mengembalikan `0`, `LoadCursorW` selalu mengembalikan `0x0001_0001`).

- [ ] **Step 3: Implementasikan `CursorStore`, `user32_create_icon_indirect`, `user32_get_icon_info`, `user32_destroy_icon`, `user32_load_cursor_w`, dan integrasi `user32_set_cursor`**

Perhatikan urutan lock §5.1: ambil snapshot bitmap via `gdi_bitmap::snapshot_bitmap` (atau ambil di dalam urutan `USER32_STATE -> GDI_BITMAP_TABLE`, tidak pernah sebaliknya). Pada `user32_set_cursor`, ambil `scale_120` dari jendela utama (`state.windows`) untuk diteruskan ke `conn.set_custom_cursor_argb8888`. Pastikan test yang memakai global `state_lock()` mereset/membersihkan `hcur` yang dibuat agar terisolasi.

- [ ] **Step 4: Jalankan test dan clippy**

Run: `cargo test -p wayland-runner -- user32_api:: user32_wave5b:: gdi_bitmap:: --test-threads=1 && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Expected: PASS, clippy 0 warning.

- [ ] **Step 5: Commit Task 4**

```bash
git add crates/wayland-runner/src/user32_api.rs crates/wayland-runner/src/user32_wave5b.rs
git commit -m "feat(user32): wire snapshot CursorStore, GetIconInfo, DestroyIcon, and LoadCursor shapes to wl_shm"
```

---

### Task 5: Gerbang Verifikasi Wave 2 & Uji Live Kursor Kustom

**Files:** (tanpa perubahan fitur — hanya verifikasi & perbaikan bila ditemukan regresi)

- [ ] **Step 1: Jalankan seluruh suite terarah + Miri + audit statis `AGENTS.md`**

Run:
```bash
cargo test -p portable-executable -p windows-runtime
cargo +nightly miri test -p windows-runtime -- cursor_bitmap:: input_fabric:: window_types::
cargo test -p wayland-runner -- gdi_bitmap:: gdi32_api:: gdi32_wave5b:: input_hub:: user32_api:: user32_wave5b:: wayland_protocol:: wayland_client:: --test-threads=1
cargo clippy -p windows-runtime --all-targets -- -D warnings
cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings
```
Expected: 0 kegagalan, 0 warning clippy, audit statis diff bersih (nol `.unwrap()`/`.expect()`, nol `#[allow(...)]`, nol kata merek terlarang di luar header baris 1).

- [ ] **Step 2: Build release & verifikasi live kursor kustom (hanya setelah pengguna selesai bermain sesi Round 48)**

Run:
```bash
cargo build --release -p wayland-runner
```
Lalu uji live `StarRail.exe` (dengan `DXVK_HUD` aktif dan prefix `/tmp/hsr_live` yang sudah menyimpan login/bahasa) dan pastikan:
1. Kursor kustom bawaan game tampil tajam di layar login, menu, dan papan kartu (bukan panah sistem default).
2. Kursor tersembunyi rapi saat kamera 3D terkunci (`Locked`), lalu muncul kembali normal saat keluar mode kamera / `Alt`.
3. Drag kartu & scroll wheel tetap mulus tanpa regresi Wave 1.
4. Jumlah FD (`/proc/<pid>/fd`) stabil setelah berganti-ganti menu/kursor (tidak ada kebocoran `memfd`).
