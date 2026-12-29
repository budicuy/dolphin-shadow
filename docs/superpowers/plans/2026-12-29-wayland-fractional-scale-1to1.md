# Wayland 1:1 Fractional Scaling & Fullscreen Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menjadikan tampilan `win64-wayland-runner` pas presisi **1:1 piksel fisik** pada layar host Wayland ber-fractional scaling (mis. `1920×1080 @ 1.25×`), dengan fullscreen otomatis saat ukuran jendela menyamai layar penuh, koordinat pointer mouse akurat, dan metrik display dinamis.

**Architecture:** Tambahkan definisi protokol statis `wp_viewporter` + `wp_fractional_scale_manager_v1` dan opcode `xdg_toplevel.set_fullscreen`/`unset_fullscreen` di `wayland_protocol.rs`, kelola `wp_viewport.set_destination(logical_w, logical_h)` + `preferred_scale` + transisi fullscreen di `wayland_client.rs` (sambil menjaga `phys_width`/`phys_height` terpisah dari ukuran logis), lalu konversikan koordinat pointer Wayland (logis → piksel fisik guest) dan baca resolusi output dinamis di `user32_api.rs` & `gdi32_api.rs`.

**Tech Stack:** Rust (`crates/wayland-runner`), `libwayland-client.so.0` (`dlopen`), `wp_viewporter` v1, `wp_fractional_scale_manager_v1` v1, `xdg_wm_base` v7.

**Spec:** `docs/superpowers/specs/2026-12-29-wayland-fractional-scale-1to1-design.md`

## Global Constraints

- Perubahan terisolasi penuh di `crates/wayland-runner` (4 crate inti `#![no_std]` tidak berubah, nol dependensi baru di `Cargo.toml`).
- Header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`; nol kata `dolphin`/`shadow` di luar header baris 1.
- Nol `#[allow(...)]`, nol `#![allow(...)]`, `dead_code = "deny"`, nol hardcode nama game/resolusi tetap/skala tetap.
- Disiplin Tipe Data & ABI: newtype `#[repr(transparent)]` (`FractionalScale120`), tipe fixed-width pada struct ABI `#[repr(C)]` beserta compile-time `size_of` assertion, aritmetika aman (`checked_*` / `TryFrom`), komentar kernel-doc + `// SAFETY:`.
- Setiap task mengikuti TDD ketat (RED → verify RED → GREEN → verify GREEN → commit) dan lulus `cargo test --workspace` serta `cargo clippy --workspace --all-targets -- -D warnings`.

## Review Focus

1. **Skala nol atau dimensi non-positif:** `preferred_scale(0)` atau dimensi `<= 0` tidak boleh menyebabkan divide-by-zero/panic; skala fallback ke `120` (`1.0×`) dan dimensi logis minimal `1×1` (diuji di Task 2).
2. **Perubahan skala dinamis mid-session (`on_preferred_scale`):** Perubahan skala setelah jendela aktif harus langsung memperbarui `wp_viewport.set_destination` + `xdg_surface.set_window_geometry` tanpa menimpa `phys_width`/`phys_height` guest (diuji di Task 2).
3. **Compositor tanpa `wp_fractional_scale_manager_v1` atau tanpa `wp_viewporter`:** Tidak boleh dereference pointer null; fallback skala memakai `wl_output.scale * 120` dan fungsi viewport aman menjadi no-op bila proxy null (diuji di Task 2).
4. **Transisi Fullscreen ↔ Windowed idempoten:** Resize `320×240` → `1920×1080` → `1280×720` memanggil `set_fullscreen` lalu `unset_fullscreen` tepat saat status berubah, dan `xdg_toplevel.configure(1536, 864)` tidak menimpa ukuran fisik `1920×1080` (diuji di Task 2).
5. **Koordinat pointer tepi/negatif dan `l_param` klik tombol:** Koordinat logis negatif atau melewati tepi permukaan di-clamp ke `[0, client_w - 1]` / `[0, client_h - 1]`, dan `WM_LBUTTONDOWN`/`WM_LBUTTONUP`/`WM_RBUTTONDOWN`/`WM_RBUTTONUP` mengemas `state.cursor_pos` ke `l_param` `(y << 16) | x` (diuji di Task 3).

---

### Task 1: Protokol Wayland `wp_viewporter`, `wp_fractional_scale_v1`, & Opcode Fullscreen

**Files:**
- Modify: `crates/wayland-runner/src/wayland_protocol.rs`

**Interfaces:**
- Consumes: `WlInterface`, `WlMessage`, `leak_messages`, `leak_types` di `wayland_protocol.rs`.
- Produces:
  - Konstanta: `XDG_TOPLEVEL_SET_FULLSCREEN: u32 = 11`, `XDG_TOPLEVEL_UNSET_FULLSCREEN: u32 = 12`, `WP_VIEWPORTER_DESTROY: u32 = 0`, `WP_VIEWPORTER_GET_VIEWPORT: u32 = 1`, `WP_VIEWPORT_DESTROY: u32 = 0`, `WP_VIEWPORT_SET_DESTINATION: u32 = 2`, `WP_FRACTIONAL_SCALE_MGR_DESTROY: u32 = 0`, `WP_FRACTIONAL_SCALE_MGR_GET: u32 = 1`, `WP_FRACTIONAL_SCALE_DESTROY: u32 = 0`.
  - `#[repr(C)] pub struct WpFractionalScaleListener { pub preferred_scale: unsafe extern "C" fn(*mut c_void, *mut c_void, u32) }` (`size_of == 8`).
  - `#[derive(Clone, Copy)] pub struct ScalingInterfaces { pub viewporter: *const WlInterface, pub viewport: *const WlInterface, pub fractional_scale_manager: *const WlInterface, pub fractional_scale: *const WlInterface }` dengan `pub fn init(wl_surface_iface: *const WlInterface) -> Self`.

- [ ] **Step 1: Write the failing test**

Tambahkan test `wayland_protocol_scaling_and_fullscreen_interfaces_match_xml_v1` di `crates/wayland-runner/src/wayland_protocol.rs`:

```rust
#[test]
fn wayland_protocol_scaling_and_fullscreen_interfaces_match_xml_v1() {
    assert_eq!(XDG_TOPLEVEL_SET_FULLSCREEN, 11);
    assert_eq!(XDG_TOPLEVEL_UNSET_FULLSCREEN, 12);
    assert_eq!(WP_VIEWPORTER_GET_VIEWPORT, 1);
    assert_eq!(WP_VIEWPORT_SET_DESTINATION, 2);
    assert_eq!(WP_FRACTIONAL_SCALE_MGR_GET, 1);
    assert_eq!(core::mem::size_of::<WpFractionalScaleListener>(), 8);

    let null_iface = core::ptr::null::<WlInterface>();
    let scaling = ScalingInterfaces::build(null_iface);
    // SAFETY: Pointer berasal dari `ScalingInterfaces::build` yang hidup `'static`.
    unsafe {
        assert_eq!((*scaling.viewporter).version, 1);
        assert_eq!((*scaling.viewporter).method_count, 2);
        assert_eq!((*scaling.viewporter).event_count, 0);
        let get_vp_sig =
            core::ffi::CStr::from_ptr((*(*scaling.viewporter).methods.add(1)).signature);
        assert_eq!(get_vp_sig.to_bytes(), b"no");

        assert_eq!((*scaling.viewport).version, 1);
        assert_eq!((*scaling.viewport).method_count, 3);
        let set_dst_sig =
            core::ffi::CStr::from_ptr((*(*scaling.viewport).methods.add(2)).signature);
        assert_eq!(set_dst_sig.to_bytes(), b"ii");

        assert_eq!((*scaling.fractional_scale_manager).version, 1);
        assert_eq!((*scaling.fractional_scale_manager).method_count, 2);
        let get_fs_sig = core::ffi::CStr::from_ptr(
            (*(*scaling.fractional_scale_manager).methods.add(1)).signature,
        );
        assert_eq!(get_fs_sig.to_bytes(), b"no");

        assert_eq!((*scaling.fractional_scale).version, 1);
        assert_eq!((*scaling.fractional_scale).method_count, 1);
        assert_eq!((*scaling.fractional_scale).event_count, 1);
        let pref_sig =
            core::ffi::CStr::from_ptr((*(*scaling.fractional_scale).events).signature);
        assert_eq!(pref_sig.to_bytes(), b"u");
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p wayland-runner wayland_protocol_scaling_and_fullscreen_interfaces_match_xml_v1`
Expected: FAIL (compile error karena konstanta, `WpFractionalScaleListener`, dan `ScalingInterfaces` belum didefinisikan).

- [ ] **Step 3: Implement opcodes, `WpFractionalScaleListener`, and `ScalingInterfaces` in `crates/wayland-runner/src/wayland_protocol.rs`**

Tambahkan konstanta opcode yang diverifikasi dari `xdg-shell.xml`, `viewporter.xml`, dan `fractional-scale-v1.xml`, definisikan `WpFractionalScaleListener` dengan compile-time `size_of == 8`, serta `ScalingInterfaces::init`/`build` memakai `OnceLock<ScalingInterfaces>` mengikuti pola `UnstablePointerInterfaces` (request `wp_viewporter`: `destroy ""`, `get_viewport "no"`; `wp_viewport`: `destroy ""`, `set_source "ffff"`, `set_destination "ii"`; `wp_fractional_scale_manager_v1`: `destroy ""`, `get_fractional_scale "no"`; `wp_fractional_scale_v1`: `destroy ""`, event `preferred_scale "u"`).

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p wayland-runner wayland_protocol`
Expected: PASS (4/4 test pada modul `wayland_protocol`).

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/wayland_protocol.rs
git commit -m "feat(wayland-runner): add wp_viewporter, fractional-scale-v1, and fullscreen protocol definitions"
```

---

### Task 2: Skala Fraksional, `wp_viewport`, dan Fullscreen di `WaylandConnection`

**Files:**
- Modify: `crates/wayland-runner/src/wayland_client.rs`

**Interfaces:**
- Consumes: seluruh konstanta, `WpFractionalScaleListener`, dan `ScalingInterfaces` dari Task 1.
- Produces:
  - `#[repr(transparent)] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct FractionalScale120(u32)` dengan `FractionalScale120::UNITY`, `FractionalScale120::from_raw_or_unity(raw: u32) -> Self`, `FractionalScale120::from_integer_scale(factor: i32) -> Self`, dan `FractionalScale120::raw(self) -> u32`.
  - `pub fn physical_to_logical_dim(phys: i32, scale: FractionalScale120) -> i32`.
  - `pub fn logical_coord_to_physical(coord: f64, scale: FractionalScale120) -> i32`.
  - Method `WaylandWindowHandle`: `pub fn scale_120(&self) -> FractionalScale120`, `pub fn physical_dimensions(&self) -> (i32, i32)`, `pub fn is_fullscreen(&self) -> bool`.
  - Update `WaylandConnection`: bind `wp_viewporter` & `wp_fractional_scale_manager_v1`, simpan `output_scale` di `on_output_scale`, pasang viewport + fractional scale + fullscreen otomatis di `create_window` dan `resize_window`, re-apply viewport saat `on_preferred_scale` terpanggil dinamis, hancurkan semua proxy dalam urutan aman pada `destroy_window` dan `Drop`.

- [ ] **Step 1: Write the failing tests**

Tambahkan 2 unit test di `crates/wayland-runner/src/wayland_client.rs`:
1. `wayland_fractional_scale_math_handles_all_scales_and_bounds`:
   - `FractionalScale120::from_raw_or_unity(0)` == `FractionalScale120::UNITY` (`120`); `from_integer_scale(0)` == `120`; `from_integer_scale(2)` == `240`.
   - `physical_to_logical_dim`: `(1920, 120) -> 1920`, `(1920, 150) -> 1536`, `(1080, 150) -> 864`, `(1920, 180) -> 1280`, `(1080, 180) -> 720`, `(1920, 210) -> 1097`, `(1080, 210) -> 617`, `(1920, 240) -> 960`, `(0, 150) -> 1`, `(-50, 150) -> 1`.
   - `logical_coord_to_physical`: `(0.0, 150) -> 0`, `(768.0, 150) -> 960`, `(1536.0, 150) -> 1920`, `(432.0, 150) -> 540`, `(864.0, 150) -> 1080`, `(-4.0, 150) -> -5`.
   - Helper murni `should_be_fullscreen(phys_w, phys_h, out_w, out_h) -> bool`: `(1920, 1080, 1920, 1080) == true`, `(1280, 720, 1920, 1080) == false`, `(320, 240, 1920, 1080) == false`.
   - Simulasi `on_preferred_scale` pada `WindowCallbackCtx` dengan proxy `viewport`/`xdg_surface` null (Review Focus #2 & #3): memverifikasi `scale_120` ter-update ke `180`, `phys_width`/`phys_height` tetap `1920×1080`, dan `logical_width`/`logical_height` berubah ke `1280×720` tanpa null-deref; serta `on_preferred_scale(0)` tidak menurunkan skala ke 0 (fallback `120`).
2. `wayland_live_window_applies_fractional_scale_viewport_and_fullscreen_transition` (aktif bila `WAYLAND_DISPLAY` ada):
   - Buka koneksi, buat jendela `320×240` → cek `win.physical_dimensions() == (320, 240)`, `!win.is_fullscreen()`, `win.scale_120().raw() >= 120`, `conn.roundtrip().is_ok()`.
   - Panggil `conn.resize_window(&mut win, out_w, out_h)` → cek `win.is_fullscreen()`, `win.physical_dimensions() == (out_w, out_h)`, `conn.roundtrip().is_ok()`.
   - Panggil `conn.resize_window(&mut win, 640, 360)` → cek `!win.is_fullscreen()`, `win.physical_dimensions() == (640, 360)`, `conn.roundtrip().is_ok()`.
   - Panggil `conn.destroy_window(win)` → tidak ada error protokol.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p wayland-runner wayland_fractional_scale_math_handles_all_scales_and_bounds`
Expected: FAIL (compile error karena `FractionalScale120`, `physical_to_logical_dim`, `logical_coord_to_physical`, dan `should_be_fullscreen` belum ada).

- [ ] **Step 3: Implement fractional scaling, `wp_viewport`, and fullscreen lifecycle in `crates/wayland-runner/src/wayland_client.rs`**

- Definisikan `FractionalScale120`, `physical_to_logical_dim`, `logical_coord_to_physical`, dan `should_be_fullscreen`.
- Di `WaylandLibrary::load`: inisialisasi `scaling: ScalingInterfaces::init(surface_iface)`.
- Di `RegistryGlobals`: simpan `viewporter_iface`, `fractional_scale_mgr_iface`, `viewporter`, `fractional_scale_manager`, dan `output_scale: i32` (default `1`, diperbarui di `on_output_scale` jika `factor > 0`). Bind `wp_viewporter` (v1) dan `wp_fractional_scale_manager_v1` (v1) pada `on_registry_global`.
- Di `WindowCallbackCtx`: simpan `phys_width`, `phys_height`, `logical_width`, `logical_height`, `scale_120: FractionalScale120`, `fullscreen: bool`, `viewport: *mut c_void`, `xdg_surface: *mut c_void`.
  - Buat helper `apply_surface_geometry(ctx: &mut WindowCallbackCtx)`: hitung `(lw, lh) = (physical_to_logical_dim(ctx.phys_width, ctx.scale_120), physical_to_logical_dim(ctx.phys_height, ctx.scale_120))`; simpan ke `logical_width`/`logical_height`; bila `!ctx.viewport.is_null()` panggil `wp_viewport.set_destination(lw, lh)`; bila `!ctx.xdg_surface.is_null()` panggil `xdg_surface.set_window_geometry(0, 0, lw, lh)`.
  - `on_preferred_scale(data, _fs, scale)`: perbarui `ctx.scale_120 = FractionalScale120::from_raw_or_unity(scale)` lalu panggil `apply_surface_geometry(ctx)`.
  - `on_xdg_toplevel_configure`: simpan `width`/`height` hanya ke `ctx.logical_width`/`ctx.logical_height` (JANGAN timpa `phys_width`/`phys_height`).
- Di `create_window`: buat `wp_viewport` & `wp_fractional_scale_v1` sebelum `wl_surface.commit()` awal; bila `should_be_fullscreen(w, h, out_w, out_h)` panggil `xdg_toplevel.set_fullscreen(self.globals.output)` dan tandai `fullscreen = true`; setelah loop `roundtrip()` awal (ketika `preferred_scale` sudah masuk), panggil `apply_surface_geometry` + `wl_surface.commit()` + `display_flush()`.
- Di `resize_window(&self, window: &mut WaylandWindowHandle, width: i32, height: i32)`: perbarui `phys_width`/`phys_height`, cek `want_fs = should_be_fullscreen(w, h, out_w, out_h)` dan kirim `set_fullscreen`/`unset_fullscreen` hanya saat `want_fs != window.callback_ctx.fullscreen`, panggil `apply_surface_geometry`, `wl_surface.commit()`, dan `display_flush()` (plus satu `roundtrip()` bila transisi fullscreen berubah agar `ack_configure` selesai sebelum swapchain dibuat).
- Di `destroy_window`: hancurkan `fractional_scale` (`WP_FRACTIONAL_SCALE_DESTROY`) dan `viewport` (`WP_VIEWPORT_DESTROY`) sebelum `xdg_toplevel` → `xdg_surface` → `wl_surface`.
- Di `Drop for WaylandConnection`: hancurkan `fractional_scale_manager` (`WP_FRACTIONAL_SCALE_MGR_DESTROY`) dan `viewporter` (`WP_VIEWPORTER_DESTROY`) bila non-null.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p wayland-runner wayland_`
Expected: PASS (seluruh test `wayland_protocol` dan `wayland_client`, termasuk live Wayland window test di host).

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/wayland_client.rs
git commit -m "feat(wayland-runner): apply wp_viewport fractional scaling and automatic fullscreen"
```

---

### Task 3: Metrik Display Dinamis, Konversi Pointer Fisik, & Verifikasi Live `StarRail.exe`

**Files:**
- Modify: `crates/wayland-runner/src/user32_api.rs`
- Modify: `crates/wayland-runner/src/gdi32_api.rs`

**Interfaces:**
- Consumes: `FractionalScale120`, `logical_coord_to_physical`, `WaylandWindowHandle::scale_120`, `WaylandConnection::output_dimensions` dari Task 2.
- Produces:
  - `pub(crate) fn primary_output_dimensions() -> (i32, i32)` di `user32_api.rs` (dipakai oleh `user32_get_system_metrics` dan `gdi32_get_device_caps`).
  - Helper murni `map_logical_pointer_to_client(x: f64, y: f64, scale: FractionalScale120, client_w: i32, client_h: i32) -> PointLayout` di `user32_api.rs`.
  - Helper `pack_point_lparam(pt: PointLayout) -> i64` dipakai untuk `WM_MOUSEMOVE` dan `WM_LBUTTONDOWN`/`WM_LBUTTONUP`/`WM_RBUTTONDOWN`/`WM_RBUTTONUP`.

- [ ] **Step 1: Write the failing test**

Tambahkan unit test `user32_pointer_motion_and_buttons_scale_logical_coords_and_pack_lparam` di `crates/wayland-runner/src/user32_api.rs`:

```rust
#[test]
fn user32_pointer_motion_and_buttons_scale_logical_coords_and_pack_lparam() {
    let scale_125 = crate::wayland_client::FractionalScale120::from_raw_or_unity(150);
    // Tengah layar logis 1536x864 @ 1.25x -> tepat tengah fisik 1920x1080 = (960, 540).
    let mid = map_logical_pointer_to_client(768.0, 432.0, scale_125, 1920, 1080);
    assert_eq!(mid, PointLayout { x: 960, y: 540 });
    // Koordinat negatif dan melewati batas tepi harus di-clamp ke [0, w-1] x [0, h-1].
    let neg = map_logical_pointer_to_client(-10.0, -5.0, scale_125, 1920, 1080);
    assert_eq!(neg, PointLayout { x: 0, y: 0 });
    let over = map_logical_pointer_to_client(1600.0, 900.0, scale_125, 1920, 1080);
    assert_eq!(over, PointLayout { x: 1919, y: 1079 });

    // `WM_LBUTTONDOWN` wajib membawa `l_param = (y << 16) | x` sesuai `cursor_pos`.
    let mut state = User32State::default();
    state.cursor_pos = PointLayout { x: 960, y: 540 };
    apply_wayland_event_to_state(
        &mut state,
        0x10010,
        crate::wayland_client::WaylandInputEvent::PointerButton {
            button: 0x110,
            pressed: true,
            time_ms: 42,
        },
    );
    let Some(msg) = state.msg_queue.pop() else {
        panic!("expected WM_LBUTTONDOWN message");
    };
    assert_eq!(msg.message, WM_LBUTTONDOWN);
    assert_eq!(msg.l_param, (540i64 << 16) | 960i64);

    // `primary_output_dimensions` mengembalikan dimensi positif dan konsisten dengan `GetSystemMetrics`.
    let (w, h) = primary_output_dimensions();
    assert!(w > 0 && h > 0);
    assert_eq!(user32_get_system_metrics(0), w);
    assert_eq!(user32_get_system_metrics(1), h);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p wayland-runner user32_pointer_motion_and_buttons_scale_logical_coords_and_pack_lparam`
Expected: FAIL (compile error karena `map_logical_pointer_to_client` & `primary_output_dimensions` belum ada, serta `WM_LBUTTONDOWN` masih `l_param == 0`).

- [ ] **Step 3: Implement dynamic output metrics and scaled pointer input in `user32_api.rs` and `gdi32_api.rs`**

- Di `crates/wayland-runner/src/user32_api.rs`:
  - Tambahkan `pub(crate) fn primary_output_dimensions() -> (i32, i32)` yang membaca `state_lock()` → `wayland.as_ref().map_or((1920, 1080), WaylandConnection::output_dimensions)`.
  - Perbarui `user32_get_system_metrics` memakai `primary_output_dimensions()` untuk indeks `0 | 78` (lebar) dan `1 | 79` (tinggi).
  - Tambahkan `map_logical_pointer_to_client` dan `pack_point_lparam`.
  - Di `apply_wayland_event_to_state`:
    - Untuk `WaylandInputEvent::PointerMotion { x, y, time_ms }`, ambil `scale_120` dari `WaylandWindowHandle` milik `target_hwnd` (fallback `FractionalScale120::UNITY`) dan `(client_w, client_h)` dari `state.registry.get(WindowHandle(target_hwnd))` (fallback `primary_output_dimensions()`), lalu set `state.cursor_pos = map_logical_pointer_to_client(x, y, scale, client_w, client_h)` dan `l_param = pack_point_lparam(state.cursor_pos)`.
    - Untuk `WaylandInputEvent::PointerButton`, set `l_param = pack_point_lparam(state.cursor_pos)`.
- Di `crates/wayland-runner/src/gdi32_api.rs`:
  - Perbarui `gdi32_get_device_caps` memanggil `crate::user32_api::primary_output_dimensions()` untuk `8 | 118` (`HORZRES`/`DESKTOPHORZRES`) dan `10 | 117` (`VERTRES`/`DESKTOPVERTRES`).

- [ ] **Step 4: Run full workspace tests, clippy, and release build**

Run:
```bash
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo build --release --workspace
```
Expected: seluruh test PASS, 0 clippy warnings, build release sukses.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/user32_api.rs crates/wayland-runner/src/gdi32_api.rs
git commit -m "feat(wayland-runner): scale Wayland pointer coords to physical pixels and use dynamic display metrics"
```

- [ ] **Step 6: Verify live `StarRail.exe` 1:1 visual fit in Wayland and clean temporary files**

- Siapkan prefix sementara `/tmp/hsr_scale_verify` (DXVK `dxgi.dll`/`d3d11.dll` + Fonts), jalankan `./target/release/win64-wayland-runner run --driver-mode=safe --drive=D=/mnt/SSD_Data/GAME/HSR /mnt/SSD_Data/GAME/HSR/StarRail.exe`, tangkap screenshot `spectacle` saat Login Modal tampil, dan inspeksi lewat `read_file`:
  - Modal HoYoverse tepat di tengah layar (tidak tergeser).
  - Ikon kanan-atas (`Announcement`/`Log In`/`Quit`) dan teks versi kiri-bawah (`OSPRODWin4.8.0_...`) terlihat utuh tanpa terpotong di tepi kanan maupun bawah.
  - Frame terus berjalan lancar (~60 FPS, 0 crash).
- Hapus `/tmp/hsr_scale_verify*`, pastikan 0 proses zombie, dan verifikasi `git status` bersih serta `AGENTS.md` 0 pelanggaran.
