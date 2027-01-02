# Menambah Game Baru di `dolphin-shadow`

Panduan singkat 5 langkah untuk menguji dan mengonfigurasi game Windows modern pada runtime `dolphin-shadow` (`x86-64-v3`, `/dev/ntsync`, Wayland, DXVK / vkd3d-proton).

## 1. Pastikan Lingkungan Siap (`doctor`)

Jalankan diagnostik non-destruktif untuk memastikan seluruh prasyarat modern terpenuhi:

```bash
dolphin-shadow doctor
```

Periksa bahwa baris-baris berikut berstatus `[OK]`:
- `cpu-isa`: `x86-64-v3 ok` (catat `fsgsbase=yes|no`; CPU AMD Zen 2 tetap didukung walau `no`).
- `ntsync`: `/dev/ntsync readable/writable` (kernel Linux >= 6.14).
- `wayland`: terhubung ke compositor Wayland aktif.
- `vulkan`: loader Vulkan 1.3+, ICD driver (`[amd/radv]`, `[intel/anv]`, atau `[nvidia/nvidia]`), dan `gpl=yes` (`VK_EXT_graphics_pipeline_library`).
- `graphics-dlls`: seluruh 16 DLL runtime siap (4 DXVK + 2 vkd3d-proton + 10 `wine-runtime`).

## 2. Inspeksi Impor Executable (`inspect`)

Sebelum menjalankan game pertama kali, periksa apakah ada DLL atau simbol Win32 yang belum tersedia:

```bash
dolphin-shadow inspect /path/to/Game.exe
```

## 3. Uji Jalan Awal dengan Log Opt-in (`DEBUG_INFO=1`)

Secara default `dolphin-shadow` berjalan senyap (nol baris debug). Aktifkan log sementara pada prefix uji terisolasi di `/tmp`:

```bash
DEBUG_INFO=1 dolphin-shadow run --prefix=/tmp/test_game /path/to/Game.exe
```

Untuk game DirectX 11 yang ingin diverifikasi FPS/VRAM/status shader, tambahkan `DXVK_HUD`:

```bash
DXVK_HUD=fps,memory,compiler DEBUG_INFO=1 dolphin-shadow run --prefix=/tmp/test_game /path/to/Game.exe
```

Catat setiap baris `[MISSING]`, `[LOAD-MISS]`, atau `[PROC-MISS]` jika game gagal mencapai layar login/menu. (Filter swapchain SDR 10-bit hanya aktif otomatis saat `DXVK_HUD` disetel non-kosong dan bukan `0`.)

## 4. Buat Profil Deklaratif (`profiles/<id>.conf`)

Salin [`profiles/TEMPLATE.conf.example`](../profiles/TEMPLATE.conf.example) ke:
- `profiles/<id>.conf` (untuk profil bawaan repositori), atau
- `~/.config/dolphin-shadow/profiles/<id>.conf` (untuk override lokal tanpa mengubah repositori).

Isi minimal `match_exe`, lalu tambahkan flag kompatibilitas atau `env = KEY=VALUE` yang diperlukan (perhatikan denylist `env` pada template). Setelah selesai, validasi seluruh profil:

```bash
cargo test -p wayland-runner --bin dolphin-shadow -- profile::tests --test-threads=1
```

## 5. Ekspansi Kode (Hanya Jika Diperlukan Simbol/DLL Baru)

Jika game tetap membutuhkan DLL atau API Win32 yang belum diimplementasikan:
1. Ikuti alur baku pada [`AGENTS.md`](../AGENTS.md) §10 (alokasi `BUILTIN_*_HANDLE`, satu resolver `resolve_<dll>_symbol`, pendaftaran di `register_core_builtins` atau `graphics_builtins`, dan katalog `windows-runtime/src/symbols/`).
2. Terapkan TDD ketat (RED -> GREEN), lulus Miri untuk crate `portable-executable` dan `windows-runtime`, serta lulus `cargo clippy --workspace --all-targets -- -D warnings`.
3. Sebelum membuat rilis publik yang menyertakan bundle grafis & runtime DLL terbaru, verifikasi ulang pengunduhan/hash sumber resmi:

```bash
bash scripts/fetch-graphics-dlls.sh --force
```
