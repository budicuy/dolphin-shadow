# Desain Skala Fraksional Wayland 1:1 & Fullscreen Presisi

**Tanggal:** 2026-12-29  
**Cakupan:** Perubahan kecil terisolasi di crate `crates/wayland-runner` (4 crate inti `#![no_std]` tidak berubah).

---

## 1. Tujuan & Masalah

Saat monitor host Wayland memakai fractional scaling (mis. `HDMI-A-1` resolusi fisik `1920×1080` dengan KDE Plasma scale `1.25` / desktop logis `1536×864`), `win64-wayland-runner` saat ini menyerahkan buffer Vulkan `1920×1080` tanpa `wp_viewporter` maupun `wp_fractional_scale_v1` (`buffer_scale = 1`). Compositor lalu memperbesar buffer `1.25×` menjadi `2400×1350` piksel fisik sehingga ~20% bagian kanan dan bawah layar terpotong serta modal login bergeser dari pusat layar.

**Target:**
- Tampilan game pas presisi **1:1 piksel fisik** ke layar host (tanpa terpotong kanan/bawah, tanpa blur upscaling) pada semua faktor skala Wayland (`1.0`, `1.25`, `1.5`, `1.75`, `2.0`, dll.) dan semua resolusi monitor.
- Jendela fullscreen/borderless seukuran monitor penuh otomatis memakai `xdg_toplevel.set_fullscreen` sehingga menutupi panel desktop persis seperti `dolphin-proton`; jendela beresolusi lebih kecil tetap windowed dengan pemetaan skala 1:1 yang sama.
- Koordinat pointer mouse (gerakan dan klik tombol) tetap akurat 100% di ruang koordinat piksel fisik guest.
- `GetSystemMetrics` dan `GetDeviceCaps` melaporkan resolusi fisik monitor aktif secara dinamis (bukan hardcode `1920×1080`).

**Non-Goal & Anti-Goal:**
- Tidak mengubah 4 crate inti `#![no_std]` (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) dan tidak menambah dependensi eksternal baru.
- Tidak menerapkan upscaling buram (merender di resolusi logis lebih rendah seperti `1536×864` lalu diperbesar compositor).
- Tidak menambahkan hardcode nama game, resolusi tetap, atau skala tetap.

---

## 2. Batasan Arsitektur (`AGENTS.md`)

- Wayland-only melalui `dlopen("libwayland-client.so.0")` dan tabel `WlInterface` statis yang dicocokkan langsung dengan XML sistem (`/usr/share/wayland-protocols/stable/viewporter/viewporter.xml` dan `/usr/share/wayland-protocols/staging/fractional-scale/fractional-scale-v1.xml`).
- Nol `#[allow(...)]`, nol `#![allow(...)]`, `dead_code = "deny"`, header baris 1 `// Copyright (c) budicuy by dolphin developer 2026`, komentar kernel-doc + `// SAFETY:`, aritmetika tercek (`checked_*` / `TryFrom`), lulus `cargo test --workspace` dan `cargo clippy --workspace --all-targets -- -D warnings`.

---

## 3. Pendekatan yang Dipertimbangkan

1. **Pendekatan A (Dipilih): `wp_viewporter` + `wp_fractional_scale_manager_v1` (True 1:1 Piksel Fisik)**
   - Game melihat dan merender resolusi fisik natif monitor (`1920×1080`).
   - Surface memakai `wp_fractional_scale_v1` (fallback ke `wl_output.scale * 120` bila compositor tidak mendukungnya) untuk mendapatkan faktor skala `scale_120` (pembilang per 120, mis. `150` untuk `1.25×`).
   - `wp_viewport.set_destination(logical_w, logical_h)` dan `xdg_surface.set_window_geometry(0, 0, logical_w, logical_h)` menetapkan ukuran logis tepat (`1536×864` untuk `1920×1080 @ 1.25×`), sementara `wl_surface` tetap `buffer_scale = 1` sehingga buffer Vulkan `1920×1080` dipetakan **1:1 tepat** ke `1920×1080` piksel fisik layar.
   - *Alasan dipilih:* Menjaga ketajaman piksel fisik 1:1 tanpa blur dan bekerja otomatis untuk semua skala fraksional maupun integer.
2. **Pendekatan B (Ditolak): Melaporkan Resolusi Logis (`1536×864`) ke Game**
   - Game merender lebih kecil (`864p`) lalu diperbesar `1.25×` oleh compositor.
   - *Alasan ditolak:* Melanggar target 1:1 piksel fisik (tampilan buram dan kehilangan mode resolusi natif monitor).

---

## 4. Rancangan Teknis

### 4.1 Protokol Wayland (`crates/wayland-runner/src/wayland_protocol.rs`)
- Tambahkan opcode terverifikasi XML:
  - `XDG_TOPLEVEL_SET_FULLSCREEN = 11` (`?o` `wl_output`), `XDG_TOPLEVEL_UNSET_FULLSCREEN = 12` (`""`).
  - `WP_VIEWPORTER_DESTROY = 0`, `WP_VIEWPORTER_GET_VIEWPORT = 1` (`no`).
  - `WP_VIEWPORT_DESTROY = 0`, `WP_VIEWPORT_SET_DESTINATION = 2` (`ii`).
  - `WP_FRACTIONAL_SCALE_MGR_DESTROY = 0`, `WP_FRACTIONAL_SCALE_MGR_GET = 1` (`no`).
  - `WP_FRACTIONAL_SCALE_DESTROY = 0`.
- Tambahkan struct `ScalingInterfaces` (`wp_viewporter`, `wp_viewport`, `wp_fractional_scale_manager_v1`, `wp_fractional_scale_v1`) serta `WpFractionalScaleListener` (`preferred_scale: fn(*mut c_void, *mut c_void, u32)`) dengan compile-time `size_of` assertion.

### 4.2 Klien Wayland & Konversi Skala (`crates/wayland-runner/src/wayland_client.rs`)
- Gunakan newtype `FractionalScale120(u32)` (`#[repr(transparent)]`, default `120` = `1.0×`) dan fungsi murni teruji unit-test:
  - `physical_to_logical_dim(phys: i32, scale: FractionalScale120) -> i32`: pembulatan setengah ke atas `((i64::from(phys) * 120 + i64::from(s) / 2) / i64::from(s)).max(1)` (untuk `1920 @ 150` → `1536`, `1080 @ 150` → `864`).
  - `logical_coord_to_physical(coord: f64, scale: FractionalScale120) -> i32`: `(coord * f64::from(s) / 120.0).round()` dengan clamp aman.
- `RegistryGlobals`: bind global opsional `wp_viewporter` (v1) dan `wp_fractional_scale_manager_v1` (v1), serta simpan `output_scale: i32` dari `wl_output.scale` (fallback jika `wp_fractional_scale_manager_v1` tidak ada).
- `WindowCallbackCtx` & `WaylandWindowHandle`:
  - Pisahkan `phys_width`/`phys_height` (ukuran buffer guest) dari `logical_width`/`logical_height` (ukuran logis compositor) agar `xdg_toplevel.configure(1536, 864)` tidak menimpa ukuran fisik guest.
  - Pasang `wp_viewport` dan `wp_fractional_scale_v1` pada setiap `wl_surface` sebelum `wl_surface.commit()` awal agar `preferred_scale` diterima saat `roundtrip()` awal (sebelum swapchain Vulkan dibuat).
  - Callback `on_preferred_scale`: perbarui `scale_120`, hitung ulang `(logical_w, logical_h)`, dan langsung perbarui `wp_viewport.set_destination` + `xdg_surface.set_window_geometry` bila skala berubah dinamis.
  - Fullscreen otomatis pada `create_window` dan `resize_window`: bila `phys_w >= out_w && phys_h >= out_h`, panggil `xdg_toplevel.set_fullscreen(output)` (plus roundtrip singkat saat transisi); bila lebih kecil dan sebelumnya fullscreen, panggil `xdg_toplevel.unset_fullscreen()`.
  - Urutan bersih di `destroy_window` & `Drop`: hancurkan `wp_viewport` dan `wp_fractional_scale_v1` sebelum `xdg_toplevel`/`xdg_surface`/`wl_surface`, lalu hancurkan manager global saat `Drop`.
  - Ekspos `WaylandWindowHandle::scale_120(&self) -> FractionalScale120`.

### 4.3 Integrasi `user32` & `gdi32` (`user32_api.rs`, `gdi32_api.rs`)
- Ekspos `pub(crate) fn primary_output_dimensions() -> (i32, i32)` di `user32_api.rs` yang membaca `WaylandConnection::output_dimensions()` (fallback `(1920, 1080)`), lalu gunakan pada `user32_get_system_metrics` (`SM_CXSCREEN`/`SM_CYSCREEN`/`SM_CXVIRTUALSCREEN`/`SM_CYVIRTUALSCREEN`) dan `gdi32_get_device_caps` (`HORZRES`/`VERTRES`/`DESKTOPHORZRES`/`DESKTOPVERTRES`).
- Pada `apply_wayland_input_event` (`user32_api.rs`):
  - Konversi `PointerMotion { x, y }` dari koordinat logis Wayland ke piksel fisik guest memakai `scale_120` jendela target (di-clamp ke `0..client_w`, `0..client_h`).
  - Isikan `l_param` dari `state.cursor_pos` (`(y << 16) | x`) pada `WM_LBUTTONDOWN`/`WM_LBUTTONUP`/`WM_RBUTTONDOWN`/`WM_RBUTTONUP` agar klik mouse pada UI/modal login tepat di posisi kursor.

---

## 5. Rencana Verifikasi

1. **Unit Test TDD (RED → GREEN):**
   - Verifikasi konversi `physical_to_logical_dim` & `logical_coord_to_physical` untuk `100%`, `125%`, `150%`, `175%`, `200%` dan batas nol/ekstrem.
   - Verifikasi layout ABI `ScalingInterfaces` dan `WpFractionalScaleListener`.
   - Verifikasi `apply_wayland_input_event` mengonversi `PointerMotion(768.0, 432.0)` pada skala `1.25×` menjadi `cursor_pos = (960, 540)` dan mengisi `l_param` tombol mouse.
   - Verifikasi `wayland_connection` hidup pada host menerima `scale_120 == 150` (atau sesuai host) dan mengatur viewport tanpa error protokol.
2. **Verifikasi Visual Live `StarRail.exe` di Wayland:**
   - Ambil screenshot `spectacle` pada layar Login Modal dan periksa lewat `read_file`: modal login tepat di tengah, ikon kanan-atas (`Pengumuman` / `Log In` / `Keluar` atau versi EN) dan teks versi kiri-bawah (`OSPRODWin4.8.0_...`) tampil penuh 1:1 tanpa terpotong kanan maupun bawah.
3. **Gerbang Kualitas:** `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release --workspace`, audit `AGENTS.md`.
