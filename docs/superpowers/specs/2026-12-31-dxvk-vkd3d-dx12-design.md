# Desain Lengkap: Bundling Prebuilt DXVK & vkd3d-proton (`versions.env`), Tarball Rilis, & Dukungan Runtime DX12

**Tanggal:** 2026-12-31
**Status:** Siap ditinjau & disetujui pengguna (builder check selesai)

## 1. Tujuan & Alasan
Saat ini pengguna `dolphin-shadow` masih harus menyalin `d3d11.dll` dan `dxgi.dll` secara manual ke setiap prefix, belum ada mekanisme paket rilis tarball publik, dan DirectX 12 (`vkd3d-proton`) belum dapat dijalankan karena beberapa simbol Win32/UCRT serta thunk Vulkan belum tersedia.

Desain ini menyatukan keduanya dalam satu fondasi rilis beta publik yang siap pakai:
- **Pin versi prebuilt via `versions.env`** (pola `dolphin-proton`, namun **hanya mengunduh arsip rilis resmi & mengekstrak `.dll` x64 saja — nol source code C++/Meson, nol kompilasi DXVK/vkd3d**).
- **Auto-sync atomik ber-`.stamp`** di runtime `dolphin-shadow` sehingga prefix baru langsung terisi DLL grafis, dan update tarball otomatis memperbarui DLL di prefix lama.
- **Skrip pengemasan tarball rilis** (`dolphin-shadow` stripped + `steam.exe` + `profiles/` + `lib/{dxvk,vkd3d-proton}/` + `version` + `THIRD_PARTY_NOTICES.md`).
- **Dukungan runtime DX12 penuh untuk `vkd3d-proton`** (`d3d12.dll` + `d3d12core.dll`) beserta verifikasi 0 OS missing symbols dan uji eksekusi DX12 nyata.

## 2. Tujuan, Non-Tujuan, & Anti-Tujuan
- **Goals:**
  - `versions.env` di root repo sebagai *single source of truth* untuk `RELEASE_VERSION`, `DXVK_VERSION`/`URL`/`SHA256`, dan `VKD3D_PROTON_VERSION`/`URL`/`SHA256`.
  - `scripts/fetch-graphics-dlls.sh` mengunduh, memverifikasi SHA-256, dan mengekstrak hanya DLL x64 (`d3d11.dll`, `dxgi.dll`, `d3d10core.dll`, `d3d9.dll`, `d3d12.dll`, `d3d12core.dll`) ke `build/runtime-dlls/` (gitignored; nol `.dll` di-commit ke git).
  - Auto-sync atomik ber-`.stamp` di `wayland-runner` pada mode `ThinPrefix` dengan urutan pencarian:
    1. Override env eksplisit (`WIN64_DXVK_DIR` / `WIN64_VKD3D_DIR`, nilai `"none"` mematikan sync komponen tersebut),
    2. Sidecar bundle `<dir_binary>/lib/{dxvk,vkd3d-proton}/`,
    3. Dev staging `<dir_binary>/../../build/runtime-dlls/{dxvk,vkd3d-proton}/`,
    4. Fallback CWD `./build/runtime-dlls/{dxvk,vkd3d-proton}/`.
  - `scripts/package-release.sh` membangun binary release `dolphin-shadow` (di-`strip` untuk tarball), `steam.exe`, memverifikasi keberadaan DLL staged, menyertakan `profiles/`, `version`, dan `THIRD_PARTY_NOTICES.md` (lisensi zlib untuk DXVK & LGPL-2.1 untuk vkd3d-proton), lalu mengemas tarball `.tar.zst` (dan `.tar.xz` opsional) ke `dist/` (gitignored) beserta `.sha256`.
  - `d3d9.dll` di `crates/linux-host/src/win32/mod.rs` diubah dari `OverrideDisk` ke `FallbackAfterDisk` agar DXVK `d3d9.dll` di `system32/` otomatis dipakai bila hadir.
  - Melengkapi seluruh gap import `vkd3d-proton` (`d3d12.dll` + `d3d12core.dll`) sampai **`dolphin-shadow inspect` melaporkan 0 missing OS symbols**:
    - 5 simbol Win32 non-CRT: `ADVAPI32.dll!RegOpenKeyA`, `KERNEL32.dll!ReplaceFileA`, `KERNEL32.dll!RtlRestoreContext`, `api-ms-win-core-path-l1-1-0.dll!PathCchCombineEx`, `api-ms-win-core-path-l1-1-0.dll!PathCchRemoveFileSpec`.
    - ~68 simbol `api-ms-win-crt-*` / `ucrtbase` (string, ctype, convert, locale, stdio, runtime, math, utility, multibyte, time).
    - Regenerasi `crates/wayland-runner/src/backend/vulkan/thunks.rs` via `scripts/gen_vulkan_thunks.py` mencakup seluruh simbol Vulkan dari `d3d11.dll`, `dxgi.dll`, `d3d9.dll`, `d3d10core.dll`, `d3d12.dll`, dan `d3d12core.dll` (menutup 70 fungsi Vulkan yang sebelumnya belum tercakup, sekaligus mengecek apakah ada fungsi Vulkan `> 11` argumen yang perlu ditangani).
  - Verifikasi nyata DX12 end-to-end: fixture/smoke PE64 DX12 (`D3D12CreateDevice` + `CreateCommandQueue` + swapchain/present ke Wayland melalui `d3d12.dll` + `d3d12core.dll` + `dxgi.dll` nyata) **dan** uji zero-regression ZZZ v3.4.0 (`PROFILE=zzz`) & HSR v4.8.0 (`PROFILE=hsr`) langsung dari hasil ekstrak tarball rilis tanpa menyalin DLL manual.
- **Non-Goals:**
  - Kompilasi DXVK / vkd3d-proton dari source code (tidak butuh `meson`, `mingw-w64`, atau `glslang`).
  - `dxvk-nvapi` (`nvapi64.dll`), DLSS/FSR upscaler DLL, Media Foundation (`mfplat`), atau dukungan 32-bit WoW64.
  - Auto-download DLL dari internet saat runtime (pengunduhan hanya terjadi di skrip maintainer/build `scripts/fetch-graphics-dlls.sh`, bukan oleh binary `dolphin-shadow` saat user bermain).
- **Anti-Goals:**
  - Menyimpan binary `.dll` besar di riwayat git.
  - Meng-embed `.dll` 16+ MB ke dalam executable Rust `dolphin-shadow` (menghancurkan keunggulan binary 3,5 MB dan mempersulit update DLL).
  - Menimpa DLL kustom milik pengguna secara diam-diam saat env override `=none` aktif, atau menimbulkan efek samping disk di mode `FlatLegacy`.
  - Melanggar aturan `AGENTS.md` (termasuk `#![no_std]` di 4 crate inti, nol `#[allow]`, nol `.unwrap()`/`.expect()`, batas ukuran file 1.000/1.200 baris, Miri 0 UB/0 leak, nol nama game di `crates/`).

## 3. Batasan & Kepatuhan Arsitektur
- **Kepatuhan `AGENTS.md`:**
  - `crates/portable-executable`, `crates/windows-runtime`, `crates/linux-host`, `crates/executable-runner` tetap `#![no_std]` tanpa `std`/`libc` pada target non-test.
  - File baru di `crates/linux-host/src/win32/msvcrt/` bila `memory_io.rs` (948 baris) atau `string_math.rs` mendekati batas 1.000 baris produksi / 1.200 total wajib dipecah ke submodul terpisah (mis. `msvcrt/convert_locale.rs` dan/atau `msvcrt/ctype_mb.rs`) agar tetap nyaman di bawah 600–800 baris.
  - `crates/wayland-runner/src/backend/vulkan/thunks.rs` adalah file generator resmi (`//! @generated by scripts/gen_vulkan_thunks.py` di baris ke-2) sehingga dikecualikan dari batas ukuran file per `AGENTS.md` §10.
  - `clippy --workspace --all-targets -- -D warnings`, Miri (`portable-executable` + `windows-runtime`), dan seluruh 608+ test wajib hijau.
  - Dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`, `/mnt/SSD_Data/GAME/*`, atau `/tmp/hsr_live/user_registry.bin`.
- **Kepatuhan Lisensi Redistribusi Publik:**
  - DXVK berlisensi **zlib**; vkd3d-proton berlisensi **LGPL-2.1**. Tarball rilis menyertakan `THIRD_PARTY_NOTICES.md` yang mencantumkan versi terpin, URL rilis sumber resmi, teks lisensi, serta *written offer* LGPL-2.1 §6(b) (berlaku minimal 3 tahun) agar distribusi `.dll` tanpa source code di dalam tarball tetap patuh penuh terhadap LGPL-2.1 *(keputusan desain implementer)*.

## 4. Pendekatan yang Dipertimbangkan
1. **Sidecar `lib/` di tarball (`versions.env` + fetch prebuilt + auto-sync) dikerjakan 2 tahap terpisah (Tahap A packaging, Tahap B DX12):** Diff lebih kecil per PR, namun membutuhkan dua siklus desain/plan/review terpisah sebelum fitur DX12 tersedia di tarball.
2. **Sidecar `lib/` di tarball (`versions.env` + fetch prebuilt + auto-sync) + dukungan runtime DX12 dalam 1 siklus gabungan (Dipilih pengguna — Pendekatan 2):** Langsung menghasilkan tarball beta publik yang lengkap (DX9/DX10/DX11/DX12 siap pakai), dengan binary `dolphin-shadow` tetap ramping (~3,5 MB stripped), update DXVK/vkd3d-proton cukup 1 edit di `versions.env`, dan nol kompilasi C++.
3. **Embed `.dll` ke dalam binary via `include_bytes!`:** Ditolak karena membengkakkan binary dari 3,5 MB ke ~20 MB dan memaksa kompilasi ulang Rust setiap kali update DXVK/vkd3d-proton.

## 5. Rincian Desain

### 5.1 Pin Versi (`versions.env`) & Fetcher Prebuilt (`scripts/fetch-graphics-dlls.sh`)
- `versions.env` di root repo (shell-sourceable `KEY=VALUE`, rilis resmi upstream GitHub terverifikasi):
  - `RELEASE_VERSION=0.1.0-beta.1`
  - `DXVK_VERSION=3.2.1`
  - `DXVK_URL=https://github.com/doitsujin/dxvk/releases/download/v3.2.1/dxvk-3.2.1.tar.gz`
  - `DXVK_SHA256=<sha256_terverifikasi_saat_fetch_pertama>`
  - `VKD3D_PROTON_VERSION=3.2`
  - `VKD3D_PROTON_URL=https://github.com/HansKristian-Work/vkd3d-proton/releases/download/v3.2/vkd3d-proton-3.2.tar.zst`
  - `VKD3D_PROTON_SHA256=<sha256_terverifikasi_saat_fetch_pertama>`
  - *(Catatan: `build/` dan `dist/` ditambahkan ke `.gitignore` agar nol binary/tarball masuk riwayat git.)*
- `scripts/fetch-graphics-dlls.sh`:
  - Membaca `versions.env`.
  - Cek stamp lokal `build/runtime-dlls/.fetch.stamp` (berisi `DXVK_SHA256` + `VKD3D_PROTON_SHA256`); skip unduh bila seluruh `.dll` target dan stamp sudah cocok (mendukung `--force` untuk unduh ulang).
  - Mengunduh arsip ke cache sementara `build/downloads/`, memverifikasi `sha256sum` ketat (gagal keras bila hash tidak cocok), lalu mengekstrak **hanya** file DLL x64:
    - `dxvk-*/x64/{d3d11.dll,dxgi.dll,d3d10core.dll,d3d9.dll}` → `build/runtime-dlls/dxvk/`
    - `vkd3d-proton-*/x64/{d3d12.dll,d3d12core.dll}` → `build/runtime-dlls/vkd3d-proton/`
  - Tidak pernah mengekstrak file `x32/`, script setup Wine, maupun source code.

### 5.2 Auto-Sync Atomik di Runtime (`crates/wayland-runner/src/graphics_sync.rs`)
- Modul baru `graphics_sync.rs` di `wayland-runner` (dipanggil saat inisialisasi `ThinPrefix` di `main.rs`, **hanya pada proses root** — dilewati **hanya** bila `WIN64_PARENT_PID` diset / proses anak PE, **bukan** saat `--no-profile` di proses root, agar peluncuran mandiri seperti `dolphin-shadow --no-profile --prefix=/tmp/dx12 dx12_smoke.exe` tetap mendapat auto-sync DLL *(keputusan desain implementer)*).
- Resolusi direktori sumber terpisah untuk DXVK dan vkd3d-proton:
  - Env override `WIN64_DXVK_DIR` / `WIN64_VKD3D_DIR`: jika `"none"` (case-insensitive) → skip komponen itu; jika path diset eksplisit, validasi minimal wajib lulus *(keputusan desain implementer)*:
    - `WIN64_DXVK_DIR`: direktori wajib ada dan memuat minimal **`d3d11.dll` dan `dxgi.dll`** (`d3d9.dll` dan `d3d10core.dll` ikut disinkronkan bila tersedia di direktori yang sama).
    - `WIN64_VKD3D_DIR`: direktori wajib ada dan memuat **kedua berkas `d3d12.dll` dan `d3d12core.dll`** (mencegah pasangan rusak 1-DLL lolos sync lalu gagal saat runtime).
    - Jika tidak memenuhi syarat, kembalikan error jelas (tidak diam-diam fallback).
  - Default discovery: `<exe_dir>/lib/<comp>` → `<exe_dir>/../../build/runtime-dlls/<comp>` → `./build/runtime-dlls/<comp>`. Jika tidak ada satu pun yang eksis (mis. saat unit/E2E test tanpa fetch), skip secara graceful (no-op) agar 608+ test tetap lulus tanpa internet/DLL eksternal.
- Mekanisme sync atomik ber-`.stamp`:
  - Untuk setiap DLL (`d3d11.dll`, `dxgi.dll`, `d3d10core.dll`, `d3d9.dll`, `d3d12.dll`, `d3d12core.dll`) yang ada di direktori sumber:
    - Hitung stamp sumber FNV-1a 64-bit dari `(ukuran_file, mtime_secs, mtime_nanos, nama_dll)` atau isi file bila stamp belum cocok (untuk memastikan akurasi 100% tanpa overhead baca 16 MB setiap peluncuran: cek metadata `(len, mtime)` terhadap `<dest>.sync.stamp`; jika tidak cocok atau `<dest>` hilang, salin atomik via `<dest>.tmp.<pid>` → `rename` lalu tulis `<dest>.sync.stamp`).
    - Bila `<dest>` sudah ada namun tidak punya `.sync.stamp` (mis. pengguna menaruh DLL manual sebelumnya ke prefix), periksa apakah hash/ukuran berbeda — *pilihan desain:* karena tujuan auto-sync adalah membuat tarball langsung bekerja dan mudah update, bila ada bundle sumber aktif, kita salin & beri `.sync.stamp` kecuali pengguna menyetel `WIN64_DXVK_DIR=none` / `WIN64_VKD3D_DIR=none`.
- **Perubahan kebijakan `d3d9.dll`:**
  - Di `crates/linux-host/src/win32/mod.rs`, ubah registrasi `d3d9.dll` menjadi `BuiltinPriority::FallbackAfterDisk` agar `C:\windows\system32\d3d9.dll` (DXVK) diprioritaskan saat hadir, sementara test/fixture tanpa DXVK tetap memakai builtin stub `d3d9.dll`.

### 5.3 Skrip Pengemasan Tarball Rilis (`scripts/package-release.sh`) & `THIRD_PARTY_NOTICES.md`
- `scripts/package-release.sh`:
  - Memastikan `build/runtime-dlls/{dxvk,vkd3d-proton}` siap (menjalankan `fetch-graphics-dlls.sh` bila belum ada, atau menerima `--no-fetch` untuk mode offline).
  - Membangun `tools/steam-shim/build.sh` dan `cargo build --release -p wayland-runner`.
  - Menyalin `target/release/dolphin-shadow` ke staging dir lalu menjalankan `strip --strip-unneeded` pada salinan staging (tidak merusak debuginfo di `target/release/dolphin-shadow` agar `AGENTS.md` §9 `gdb`/`llvm-symbolizer` tetap berfungsi saat dev!).
  - Mengisi tata letak staging `dist/dolphin-shadow-<RELEASE_VERSION>-linux-x86_64/`:
    - `dolphin-shadow` (stripped, `0755`)
    - `steam.exe` (`0755`)
    - `profiles/*.conf` (`0644`)
    - `lib/dxvk/{d3d11.dll,dxgi.dll,d3d10core.dll,d3d9.dll}` (`0644`)
    - `lib/vkd3d-proton/{d3d12.dll,d3d12core.dll}` (`0644`)
    - `version` (berisi `RELEASE_VERSION`, `DXVK_VERSION`, `VKD3D_PROTON_VERSION`)
    - `THIRD_PARTY_NOTICES.md`
  - Mengemas menjadi `dist/dolphin-shadow-<RELEASE_VERSION>-linux-x86_64.tar.zst` (memakai `zstd -19` bila tersedia, fallback `tar.xz`) dan menulis `.sha256`.

### 5.4 Dukungan Runtime DX12 (`vkd3d-proton`)
1. **5 Simbol Win32 Non-CRT (`windows-runtime` katalog + `linux-host` implementasi):**
   - `advapi32.dll!RegOpenKeyA`: wrapper tipis memanggil `RegOpenKeyExA(hkey, subkey, 0, KEY_READ | KEY_WRITE, phkResult)` / `RegOpenKeyExW` sesuai perilaku Win32.
   - `kernel32.dll!ReplaceFileA`: translasi ANSI → UTF-16 lalu atomic replace (`renameat` setelah validasi file pengganti & target; backup opsional bila `lpBackupFileName` non-null).
   - `kernel32.dll!RtlRestoreContext`: meneruskan ke `ntdll` / implementasi restore register konteks x64 (`CONTEXT`) yang sudah ada di jalur SEH/unwind (`crates/linux-host/src/win32/kernel32/seh.rs` / `ntdll`).
   - `api-ms-win-core-path-l1-1-0.dll` → sudah dikanonisasi ke `kernel32.dll` di `aliases.rs`:
     - `PathCchCombineEx(pszPathOut, cchPathOut, pszPathIn, pszMore, dwFlags)` → mengembalikan `HRESULT` (`S_OK`, `STRSAFE_E_INSUFFICIENT_BUFFER`, `E_INVALIDARG`), menangani path relatif/absolut/UNC/drive dan normalisasi `\`/`..`.
     - `PathCchRemoveFileSpec(pszPath, cchPath)` → menghapus komponen nama file terakhir in-place, mengembalikan `S_OK` jika berubah atau `S_FALSE` jika sudah di root.
2. **~68 Simbol UCRT (`api-ms-win-crt-*` → `msvcrt.dll` / `ucrtbase.dll`):**
   - Daftarkan seluruh 68 simbol di katalog domain `windows-runtime/src/symbols/` (memverifikasi nol duplikasi lewat unit test Miri).
   - Kelompok implementasi di `crates/linux-host/src/win32/msvcrt/` (pecah ke modul terfokus seperti `convert_locale.rs` dan `ctype_mb.rs` agar semua file jauh di bawah batas 1.000 baris):
     - **String & Pencarian:** `strrchr`, `strstr`, `wcsrchr`, `wcsstr`, `strcpy`, `_strdup`, `strncat`, `strnlen`, `wcsnlen`.
     - **Ctype & Case (C/ASCII locale):** `isalnum`, `isalpha`, `isdigit`, `isprint`, `isspace`, `isxdigit`, `tolower`, `_tolower_l`, `toupper`, `_toupper_l`, `_towlower_l`, `_towupper_l`, `_iswalpha_l`, `_iswcntrl_l`, `_iswdigit_l`, `_iswlower_l`, `_iswprint_l`, `_iswpunct_l`, `_iswspace_l`, `_iswupper_l`, `_iswxdigit_l`, `__pctype_func`.
     - **Konversi Numerik:** `strtol`, `strtoll`, `strtoull`, `wcstol`, `wcstoll`, `wcstoul`, `wcstoull`, `wcstod`, `wcstof`, `_strtod_l`.
     - **Multibyte/UTF-8 & Locale:** `mbrlen`, `mbrtowc`, `mbsrtowcs`, `wcrtomb`, `wcrtomb_s`, `_mbtowc_l`, `_configthreadlocale`, `_create_locale`, `_free_locale`, `_strcoll_l`, `_strxfrm_l`, `_wcscoll_l`, `_wcsxfrm_l`, `_strftime_l`.
     - **Stdio & Runtime & Math & Utility:** `fgets`, `fgetwc`, `_ftelli64`, `_open`, `rewind`, `setbuf`, `__stdio_common_vfwprintf`, `_assert`, `_beginthreadex` (mendelegasikan ke `CreateThread` di `kernel32`), `strerror_s`, `__sys_nerr`, `lroundf`, `qsort` (heapsort/quicksort in-place `#![no_std]` memanggil comparator `extern "win64" fn(*const u8, *const u8) -> i32`).
   - Pastikan seluruh helper murni (`strtol`, `wcstod`, `qsort` logic, `PathCch*` logic, ctype tables) bila ditaruh di `windows-runtime` lulus Miri 0 UB / 0 leak.
3. **Vulkan Bridge & Thunks untuk `vkd3d-proton` (`crates/wayland-runner/src/backend/vulkan/`):**
   - Periksa seluruh simbol `vk*` di `d3d12.dll` + `d3d12core.dll` (beserta DXVK `d3d11.dll`, `dxgi.dll`, `d3d9.dll`, `d3d10core.dll`), termasuk apakah ada fungsi dengan `> 11` argumen di `scripts/gen_vulkan_thunks.py` (saat ini batas `<= 11`, sementara `clippy.toml` mengizinkan hingga 12; perpanjang jika ada fungsi Vulkan 12-argumen yang dipakai `vkd3d-proton`).
   - Regenerasi `crates/wayland-runner/src/backend/vulkan/thunks.rs` via `scripts/gen_vulkan_thunks.py`.
   - Audit `bridge.rs`: pastikan `vkGetInstanceProcAddr` / `vkGetDeviceProcAddr` mengembalikan thunk untuk seluruh fungsi baru, dan verifikasi perilaku `vkCreateDevice` / ekstensi `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` ketika `vkd3d-proton` membuat device & swapchain DX12 (termasuk `vkGetPhysicalDeviceWin32PresentationSupportKHR`, `VK_EXT_descriptor_buffer` / `VK_KHR_timeline_semaphore` / `VK_KHR_dynamic_rendering` passthrough).
4. **Verifikasi DX12 Nyata:**
   - Fixture/smoke PE64 DX12 minimal (dibangun via `rustc --target x86_64-pc-windows-msvc` seperti `tools/steam-shim`) yang memanggil `D3D12CreateDevice`, `CreateCommandQueue`, `CreateDXGIFactory1` + `CreateSwapChainForHwnd`, `CreateCommandAllocator`/`CommandList`, clear render target + `Present(1, 0)` pada jendela Wayland nyata (lulus exit code 0 dan `vkQueuePresentKHR` sukses!).
   - Uji `dolphin-shadow inspect` pada ke-6 DLL staged (`d3d11.dll`, `dxgi.dll`, `d3d10core.dll`, `d3d9.dll`, `d3d12.dll`, `d3d12core.dll`) → **0 missing OS symbols**.
   - Uji ekstraksi tarball rilis ke direktori kosong `/tmp/verify_tarball/` lalu jalankan ZZZ (`PROFILE=zzz`) dan HSR (`PROFILE=hsr`) dengan prefix kosong **tanpa menyalin satu pun `.dll` manual** → lolos ke layar login dengan bukti screenshot visual.

## 6. Yang Diserahkan ke Implementer
- Urutan tugas TDD, pemecahan modul `msvcrt/` agar taat batas ukuran file, verifikasi URL & SHA-256 resmi `versions.env`, audit fungsi Vulkan `> 11` argumen di `gen_vulkan_thunks.py`, dan pembuatan fixture uji DX12 PE64 clean-room di `fixtures/` atau `tools/`.
