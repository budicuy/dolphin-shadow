# Desain Wave 5: Pemisahan Unit Test & Perampingan Ukuran Binary Rilis

- **Tanggal:** 2027-01-02
- **Status:** Approved (disetujui user 2027-01-02 — lulus audit lintas-wave, siap masuk `/writing-plans`)
- **Lingkup Workspace:** `Cargo.toml`, `scripts/package-release.sh`, `.github/workflows/ci-release.yml`, serta seluruh 5 crate (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `wayland-runner`)
- **Prasyarat Eksekusi:** **Dijalankan secara berurutan tepat SETELAH Wave 4 selesai di-merge ke `main`** (sehingga `cli.rs` sudah terpecah menjadi `cli/tests.rs` dan `.cargo/config.toml` `x86-64-v3` sudah aktif); mematuhi penuh `AGENTS.md` (`#![no_std]` di 4 crate inti, zero `#[allow]`, zero `.unwrap()`/`.expect()`, header copyright resmi, batas `<= 1.000` baris produksi / `<= 1.200` total, konvensi `<folder>/mod.rs` tanpa pasangan `<nama>.rs` + `<nama>/`, `debug = true` tetap aktif di `[profile.release]` sesuai §9, lulus Miri pada `portable-executable` & `windows-runtime`).

---

## 1. Tujuan & Latar Belakang (*Intent & Why*)

Secara mekanisme compiler Rust, kode di dalam `#[cfg(test)]` sudah tidak dikompilasi ke binary rilis (0 byte). Namun audit penuh terhadap 382 file `.rs` menemukan **3 celah nyata** yang membuat kode test tetap bocor atau membebani kode produksi & ukuran binary rilis:
1. **Kebocoran helper khusus test ke binary rilis:** `pub fn reset_first_request_gate_for_test()` di `crates/linux-host/src/win32/ws2_32/mod.rs:242` tidak dipagari `#[cfg(test)]` (padahal seluruh pemanggilnya hanya ada di `ws2_32/tests.rs` dalam crate yang sama), sehingga ikut terkompilasi ke binary rilis. Perlu audit menyeluruh untuk memastikan **0** helper/simbol test lain bocor tanpa `#[cfg(test)]`.
2. **Kode produksi tercampur ribuan baris unit test inline:** Masih ada **47 file produksi** (di luar `cli.rs` yang sudah dipisah di Wave 4) yang menyimpan blok `#[cfg(test)] mod ... {` berukuran `>= 80` baris pada baseline `main`, dengan total **7.499 baris** kode test inline (~85% dari total baris test inline di workspace) — membuat file inti seperti `spawner.rs` (369 baris test), `ntsync.rs` (350), `graphics_sync.rs` (267), `exception.rs` (265), `cursor_bitmap.rs` (243), `filesystem.rs` (237), `hid_hook.rs` (226), `profile.rs` (218), dan `backend/input/xkb.rs` (122) terasa berat saat dibaca dan dirawat.
3. **Konfigurasi binary distribusi belum memakai LTO lintas-crate & strip penuh:** `[profile.release]` di `Cargo.toml` belum mengaktifkan `lto` maupun `codegen-units = 1`, sedangkan `scripts/package-release.sh` baru memakai `strip --strip-unneeded` terhadap `target/release/dolphin-shadow` (yang menyimpan `debug = true` sesuai `AGENTS.md` §9). Tanpa LTO penuh lintas 5 crate, fungsi mati (*dead code*) lintas-crate dari `linux-host`/`windows-runtime` dan tabel simbol non-dinamis masih tertinggal di binary distribusi.

**Tujuan utama Wave 5:**
1. Menjamin **0 kebocoran kode/helper test** ke binary distribusi (terverifikasi lewat audit sumber & pemeriksaan tabel simbol ELF).
2. Memisahkan seluruh blok unit test inline besar (`>= 80` baris — 47 file baseline `main` + setiap file hasil Wave 1–4 yang melampaui ambang 80 baris, seperti `hw_topology.rs` & `gpu_select.rs`) keluar dari file produksi ke file test terpisah tanpa melebarkan visibilitas private API dan tanpa melanggar konvensi folder `AGENTS.md` §10.
3. Menambahkan profil distribusi khusus **`[profile.dist]`** (`lto = "fat"`, `codegen-units = 1`, `debug = false`, `strip = "symbols"`) untuk `scripts/package-release.sh` agar binary rilis jauh lebih ramping **sekaligus** lebih cepat (inlining lintas-crate di atas `x86-64-v3`), sementara `[profile.release]` tetap cepat dan menyimpan `debug = true` untuk `gdb`/`llvm-symbolizer`/`perf`.

---

## 2. Goals, Non-Goals, & Anti-Goals

### Goals
- **0 kebocoran helper test ke rilis:** Menutup `reset_first_request_gate_for_test()` dan setiap helper test-only lain di balik `#[cfg(test)]` (dengan visibilitas minimal `pub(super)`/`pub(crate)`), serta memverifikasi 0 simbol/string test-only di binary hasil build distribusi.
- **Pemisahan seluruh file unit test inline `>= 80` baris (47 file baseline + pertumbuhan Wave 1–4):** Seluruh file produksi di 4 crate (`portable-executable`, `windows-runtime`, `linux-host`, `wayland-runner`) yang memiliki blok test inline `>= 80` baris saat Wave 5 dijalankan diekstrak ke file terpisah (~7.500+ baris keluar dari file produksi) sambil mempertahankan 100% seluruh unit test & Miri test tetap lulus identik.
- **Profil distribusi ramping `[profile.dist]`:** Menambahkan `[profile.dist]` di `Cargo.toml` dan mengarahkan `scripts/package-release.sh` untuk membangun `cargo build --profile dist -p wayland-runner` (menghasilkan `target/dist/dolphin-shadow`), memverifikasi penurunan nyata ukuran binary & arsip `.tar.zst` tanpa menurunkan performa runtime.
- **Tetap patuh `AGENTS.md` §9 & §10:** `[profile.release]` tetap mempertahankan `debug = true` untuk `gdb`/`llvm-symbolizer`; tidak ada pasangan `<nama>.rs` + `<nama>/` baru.

### Non-Goals
- **TIDAK** memindahkan 27 blok `#[cfg(test)]` kecil (`< 80` baris) ke puluhan file mungil 20–50 baris (dipilih Pendekatan 1 agar struktur direktori tidak terfragmentasi).
- **TIDAK** menggunakan `opt-level = "z"` atau `"s"` pada `[profile.dist]` karena ini adalah runtime game real-time 3D yang memprioritaskan throughput FPS & frame-time (`opt-level = 3` bawaan `inherits = "release"` tetap dipertahankan, dengan ukuran dipangkas lewat `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `debug = false`, dan `strip = "symbols"`).
- **TIDAK** mengubah atau menonaktifkan satu pun unit test, integration test, maupun Miri test.

### Anti-Goals
- Melebarkan fungsi internal private menjadi `pub` hanya demi memindahkan unit test ke file terpisah (wajib menggunakan child module `#[cfg(test)] mod tests;` / `#[path = "..."]` agar enkapsulasi private tetap terjaga!).
- Merusak `debug = true` pada `[profile.release]` lokal sehingga `gdb`/`llvm-symbolizer` berhenti memetakan nomor baris Rust saat debugging.
- Memasukkan helper `*_for_test` / `mock_*` baru tanpa `#[cfg(test)]` atau meninggalkan test yang terputus (`mod tests;` lupa dideklarasikan sehingga test hilang diam-diam — wajib membandingkan jumlah total test lulus sebelum vs sesudah!).

---

## 3. Pendekatan yang Dipertimbangkan (*Approaches*)

1. **Pendekatan 1 (Dipilih User): Audit 0-Leak Test + Pisah Test Inline Besar (`>= 80` baris) + Profil `[profile.dist]` (LTO Fat + Strip Penuh)**
   - Memagari seluruh helper test-only di `#[cfg(test)]`, mengekstrak seluruh blok test inline `>= 80` baris (~85% total baris test inline) ke file terpisah via child module `#[cfg(test)]`, dan menambah `[profile.dist]` untuk `scripts/package-release.sh`.
   - **Trade-off:** Build paket rilis (`--profile dist`) lebih lama karena full LTO, tetapi hanya dijalankan saat packaging rilis; build harian `cargo build --release` tetap cepat dengan `debug = true`.
2. **Pendekatan 2 (Ditolak): Pemisahan Total 100% (Seluruh 74 File Test Inline) + `[profile.dist]`**
   - Mengekstrak termasuk 27 blok test kecil 15–79 baris.
   - **Alasan ditolak:** Menambah puluhan file test mikro tanpa keuntungan navigasi yang sepadan.
3. **Pendekatan 3 (Ditolak): Fokus Ukuran Binary Saja (Tanpa Memindahkan File Test Inline)**
   - Hanya audit 0-leak + `[profile.dist]`.
   - **Alasan ditolak:** File produksi besar (`spawner.rs`, `ntsync.rs`, `filesystem.rs`, `profile.rs`, `ext_a.rs`) tetap panjang bercampur ratusan baris test.

---

## 4. Rancangan Detail

### 4.1 Audit & Penutupan Kebocoran Kode Test ke Binary Rilis
**Cakupan tegas (keputusan desainer):** Hanya memagari **hook isolasi khusus test** (bukan API pustaka publik umum dari `portable-executable`/`windows-runtime`/`linux-host`, yang sudah otomatis dibuang dari binary distribusi oleh `[profile.dist]` `lto = "fat"` + `--gc-sections` tanpa memicu cascade `dead_code = "deny"` maupun mempersempit API crate standalone).

3 hook isolasi test nyata hasil audit yang ditutup:
1. `crates/linux-host/src/win32/ws2_32/mod.rs:242` (`reset_first_request_gate_for_test`): ubah dari `pub fn` menjadi `#[cfg(test)] pub(super) fn` (seluruh 6 pemanggil berada di `ws2_32/tests.rs` dalam modul yang sama).
2. `crates/linux-host/src/debug/crash.rs` (pindahan `platform/crash_handler.rs:133` dari Wave 1, `clear_module_snapshots` — terdokumentasi eksplisit untuk isolasi unit test): ubah menjadi `#[cfg(test)] pub(crate) fn`.
3. `crates/windows-runtime/src/net_crypto/net_types.rs:106` (`FirstRequestGate::reset` — terdokumentasi eksplisit untuk isolasi unit test, dipanggil lintas-crate hanya oleh `ws2_32/mod.rs:243` di `linux-host`): tambah Cargo feature non-default `test-hooks = []` pada `crates/windows-runtime/Cargo.toml`, pagari `reset()` dengan `#[cfg(any(test, feature = "test-hooks"))]`, tambahkan asersi `gate.reset()` pada unit test `net_types.rs` agar ikut teruji Miri, dan aktifkan `windows-runtime = { path = "../windows-runtime", features = ["test-hooks"] }` **hanya** di `[dev-dependencies]` `crates/linux-host/Cargo.toml` (sehingga 0 byte pada build `release` dan `dist`!).
4. Verifikasi akhir: pastikan tidak ada fungsi `*_for_test` / `reset_*_for_test` / hook isolasi test lain yang tersisa tanpa `#[cfg(test)]` atau `feature = "test-hooks"`. *(Catatan: `fake_lstar_syscall` di `ntoskrnl/instr_emu.rs:227` adalah handler runtime nyata untuk emulasi `RDMSR IA32_LSTAR` — **bukan** kode test, jangan dihapus.)*

### 4.2 Pemisahan Unit Test Inline Besar (`>= 80` baris)
Aturan penempatan file test (100% patuh `AGENTS.md` §10 — **nol** pasangan `<nama>.rs` + `<nama>/`, **nol** pelebaran visibilitas private API):
1. **Modul berbasis folder `<folder>/mod.rs`** (contoh: `wayland-runner/src/win32/gdiplus/mod.rs`):
   - Ubah `#[cfg(test)] mod tests { ... }` menjadi `#[cfg(test)] mod tests;` dan pindahkan isi ke `<folder>/tests.rs`.
2. **Seluruh file sibling `<stem>.rs` lainnya** (termasuk `linux-host/src/win32/kernel32/ext_a.rs` — **jangan** ditaruh sebagai file yatim di dalam `kernel32/tests/` yang dikelola `kernel32/tests/mod.rs` — serta file di `portable-executable/src/`, `windows-runtime/src/{core,sync,input,net_crypto}/`, `linux-host/src/{platform,runtime,ipc,win32/*}/`, dan `wayland-runner/src/{backend/*,profile.rs,graphics_sync.rs,doctor.rs}`):
   - Gunakan deklarasi child module `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` dan pindahkan isi ke `<stem>_tests.rs` di direktori yang sama (dimulai tepat dengan `// Copyright (c) budicuy by dolphin developer 2026`).
   - **Pengecualian visibilitas lintas-modul:** `crates/wayland-runner/src/backend/input/xkb.rs:374` menggunakan `#[cfg(test)] pub(crate) mod tests` (diimpor oleh `backend/wayland/tests.rs:377` untuk `MINIMAL_US_KEYMAP` & `write_pipe_fd`), sehingga wajib diekstrak dengan mempertahankan visibilitas `#[cfg(test)] #[path = "xkb_tests.rs"] pub(crate) mod tests;`!
   - **Mengapa pola ini unggul:**
     - Tidak pernah membuat folder `<stem>/` pendamping `<stem>.rs` (patuh `AGENTS.md` §10) dan tidak menciptakan file yatim di sub-folder `tests/`.
     - `use super::*;` tetap mengakses fungsi/struct private tanpa memaksa menjadikannya `pub`.
     - File `<stem>_tests.rs` hanya di-parse & dikompilasi saat `cargo test` (dan `cargo clippy --all-targets`), 0 byte saat `cargo build --release` / `--profile dist`.

**Daftar baseline `main` (47 file produksi `>= 80` baris test inline, total `7.499` baris keluar dari kode produksi, di luar `cli.rs` yang sudah dipisah di Wave 4):**
- **`portable-executable` (6 file, 1.091 baris):** `exception.rs` (265), `import.rs` (219), `header.rs` (201), `export.rs` (166), `relocation.rs` (121), `tls.rs` (119).
- **`windows-runtime` (13 file, 2.082 baris):** `sync/ntsync.rs` (350), `input/cursor_bitmap.rs` (243), `core/handle_table.rs` (220), `core/pe_synth.rs` (203), `input/input_fabric.rs` (155), `core/module_table.rs` (147), `core/virtual_memory.rs` (131), `core/path.rs` (130), `core/diagnostics.rs` (123), `input/xinput_types.rs` (116), `net_crypto/crt_ext.rs` (92), `sync/service_table.rs` (90), `core/path_cch.rs` (82).
- **`linux-host` (19 file, 2.737 baris):** `platform/filesystem.rs` (237), `runtime/hid_hook.rs` (226), `win32/kernel32/ext_a.rs` (205), `win32/advapi32/security_sd.rs` (200), `win32/ntdll/registry.rs` (173), `runtime/process_heap.rs` (156), `runtime/process_manager.rs` (149), `runtime/job_object.rs` (149), `win32/ntdll/process_info.rs` (148), `win32/ntdll/file_section.rs` (136), `platform/ntsync_device.rs` (126), `win32/misc/pdh.rs` (124), `ipc/namespace.rs` (118), `platform/prefix_materializer.rs` (112), `platform/hw_info.rs` (105), `platform/nt_syscall_trap.rs` (99), `win32/pe_export_image.rs` (97), `platform/seh_host.rs` (94), `win32/ntdll/zw_stubs.rs` (83).
- **`wayland-runner` (9 file, 1.589 baris):** `backend/process/spawner.rs` (369), `graphics_sync.rs` (267), `profile.rs` (218), `backend/net_crypto/hooks.rs` (144), `backend/audio/fallback.rs` (144), `win32/gdiplus/mod.rs` (133), `backend/input/xkb.rs` (122, `pub(crate) mod tests`), `backend/vulkan/gpu_select.rs` (100), `doctor.rs` (92).
- **Aturan dinamis pasca Wave 1–4:** Saat Wave 5 dieksekusi, pindai ulang seluruh `crates/` terhadap ambang `>= 80` baris sehingga file yang test inline-nya tumbuh melewati 80 baris di Wave 1–4 (terutama `windows-runtime/src/core/{hw_topology.rs, gpu_select.rs}` serta modul baru `debug/*`, `bytes.rs`, `guest_mem.rs`, `com_base.rs`, `launch_env.rs` bila `>= 80` baris) ikut terekstrak otomatis!

### 4.3 Profil Distribusi Ramping `[profile.dist]` & `scripts/package-release.sh`
1. **`Cargo.toml` (root workspace):**
   - Pertahankan `[profile.release]` (`panic = "abort"`, `debug = true`) tidak berubah demi kepatuhan `AGENTS.md` §9 (`gdb`/`llvm-symbolizer`/`perf`).
   - Tambahkan profil distribusi baru:
     ```toml
     [profile.dist]
     inherits = "release"
     lto = "fat"
     codegen-units = 1
     debug = false
     strip = "symbols"
     ```
   - Keuntungan teknis:
     - `lto = "fat"` + `codegen-units = 1`: LLVM melakukan dead-code elimination & cross-crate inlining penuh di antara `portable-executable`, `windows-runtime`, `linux-host`, dan `wayland-runner` (membuang seluruh fungsi publik `linux-host` yang hanya dipakai oleh `executable-runner` atau tidak pernah terpanggil di `wayland-runner`, sekaligus meningkatkan performa hot-path `x86-64-v3`).
     - `debug = false` + `strip = "symbols"`: membuang seluruh section `.debug_*`, `.symtab`, dan `.strtab` langsung di tahap link sehingga ukuran binary distribusi menyusut drastis tanpa mengotori `target/release/dolphin-shadow`.
2. **`scripts/package-release.sh` & `.github/workflows/ci-release.yml`:**
   - Di `scripts/package-release.sh`: ganti perintah build dari `cargo build --release -p wayland-runner` menjadi `cargo build --profile dist -p wayland-runner`, salin binary dari `${REPO_ROOT}/target/dist/dolphin-shadow` ke `${STAGE}/dolphin-shadow`, **hapus** baris `strip --strip-unneeded "${STAGE}/dolphin-shadow"` beserta komentar usangnya di baris 75–77, verifikasi otomatis via `llvm-readelf -S` / `readelf -S` bahwa **0** section `.debug_*` dan **0** `.symtab` tersisa pada `${STAGE}/dolphin-shadow`, serta cetak ukuran binary akhir & `.tar.zst`.
   - Di `.github/workflows/ci-release.yml` (job `package-release`, baris 182–215) *(keputusan desainer)*:
     - Pertahankan `bash scripts/package-release.sh --no-fetch` (membangun & memaketkan `target/dist/dolphin-shadow`), lalu verifikasi bahwa binary di dalam tarball & `target/dist/dolphin-shadow` **ter-strip penuh** menggunakan `llvm-readelf -S` (sudah terpasang via paket `llvm` di baris 182, atau `readelf -S`).
     - Tambahkan langkah `cargo build --release -p wayland-runner` + `file target/release/dolphin-shadow | grep -q "with debug_info"` agar CI tetap menegakkan **kedua** kebijakan secara bersamaan: `[profile.release]` mempertahankan `debug = true` (`AGENTS.md` §9) **dan** `[profile.dist]` ter-strip penuh untuk distribusi.

---

## 5. Strategi Pengujian & Verifikasi (TDD + Gate `AGENTS.md`)

1. **Invarian Jumlah Test (Nol Test Hilang):**
   - Sebelum memulai ekstraksi file test, catat jumlah pasti test yang dijalankan per crate (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `wayland-runner`).
   - Setelah seluruh ekstraksi selesai, jumlah test yang dieksekusi & lulus **harus >= baseline sebelumnya** (0 test ter-skip atau hilang gara-gara deklarasi `mod` yang terlewat!).
2. **Audit ELF Binary Distribusi (`target/dist/dolphin-shadow`):**
   - `readelf -S target/dist/dolphin-shadow`: pastikan **0** section `.debug_*` dan **0** section `.symtab` (full strip berhasil).
   - `strings target/dist/dolphin-shadow | grep -E 'reset_first_request_gate_for_test|_for_test|PASS: wave'` (untuk pola test-only): **0 hasil**!
   - Bandingkan ukuran byte sebelum (build `release` + `strip --strip-unneeded`) vs sesudah (`target/dist/dolphin-shadow`) dan ukuran `.tar.zst` akhir.
   - Verifikasi `cargo build --release -p wayland-runner` **masih** menghasilkan `target/release/dolphin-shadow` yang memiliki `.debug_info` (menjaga kepatuhan `AGENTS.md` §9).
   - Verifikasi juga `cargo build --profile dist -p executable-runner` terkompilasi bersih **dan jalankan `target/dist/win64-runner run fixtures/windows-hello/build/hello_minimal.exe`** untuk memastikan `memory_intrinsics.rs` (`memcpy`/`memset`) tidak diubah LLVM `LoopIdiomRecognize` menjadi rekursi tak berujung di bawah `lto = "fat"` + `x86-64-v3`!
3. **Gerbang Wajib `AGENTS.md`:**
   - `cargo clippy --workspace --all-targets -- -D warnings` = 0 warnings (termasuk seluruh file `*_tests.rs` baru, 0 `#[allow]`, 0 `.unwrap()`/`.expect()`).
   - `cargo +nightly miri test -p portable-executable -p windows-runtime` = PASS penuh.
   - Seluruh unit & integration test workspace lulus (`wayland-runner -- --test-threads=1`).
   - Pastikan setiap file `*_tests.rs` / `tests.rs` baru diawali baris pertama persis `// Copyright (c) budicuy by dolphin developer 2026`.
4. **Verifikasi Live Game pada Binary Distribusi (`target/dist/dolphin-shadow`):**
   - Jalankan `target/dist/dolphin-shadow doctor` (`0 fail`).
   - Jalankan `dx12_smoke.exe` (`PASS: dx12-smoke-present`, `stderr` = 0 byte).
   - Smoke test live pada WuWa DX11/DX12, HSR, dan ZZZ menggunakan `target/dist/dolphin-shadow` untuk memastikan `lto = "fat"` + `strip = "symbols"` + `x86-64-v3` tidak memengaruhi SEH unwinding, signal handler, maupun thunk Vulkan/Win64!

---

## 6. Keputusan yang Ditinggalkan ke Builder (Implementer)
- Pengelompokan commit ekstraksi file test per crate (`portable-executable`, `windows-runtime`, `linux-host`, `wayland-runner`) agar setiap commit mudah direview dan diverifikasi jumlah test-nya.
- Pemilihan nama file sibling (`<stem>_tests.rs` vs penempatan di sub-folder `tests/` yang sudah ada di modul bersangkutan) selama nol pasangan `<nama>.rs` + `<nama>/` dan semua file mematuhi batas ukuran `AGENTS.md`.
- Penambahan `-C link-arg=-Wl,--gc-sections` bila belum aktif default pada linker untuk `dist` (dapat diverifikasi dampaknya terhadap ukuran ELF saat implementasi).
