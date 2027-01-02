# Desain Wave 1: Sistem Debug Opt-in (`DEBUG_INFO=1`) & Pemisahan Modul Debug

- **Tanggal:** 2027-01-02
- **Status:** Approved (disetujui user 2027-01-02 — siap masuk `/writing-plans`)
- **Lingkup Workspace:** `crates/linux-host`, `crates/wayland-runner`, `crates/executable-runner`, `crates/windows-runtime`
- **Prasyarat Arsitektur:** Mematuhi penuh `AGENTS.md` (`#![no_std]` di 4 crate inti, zero `#[allow]`, zero `.unwrap()`/`.expect()`, header copyright resmi, batas `<= 1.000` baris produksi / `<= 1.200` total, nol kata `wave*`/`dolphin`/`shadow` di dalam `crates/`, lulus Miri pada `portable-executable` & `windows-runtime`).

---

## 1. Tujuan & Latar Belakang (*Intent & Why*)

Saat menjalankan game (seperti Wuthering Waves, HSR, dan ZZZ) tanpa flag diagnostik apa pun, runtime saat ini masih mencetak ratusan ribu baris ke `stderr`:
- **~280.000+ baris/sesi** dari `OutputDebugStringA/W` (`crates/linux-host/src/win32/kernel32/ext_path.rs`) yang menulis langsung lewat `sys_write(STANDARD_ERROR, ...)` selama gameplay.
- **~1.700+ baris/sesi** dari DXVK karena `DXVK_LOG_LEVEL` tidak diset `none` secara default (dan hal serupa untuk `VKD3D_DEBUG`).
- **Ratusan baris/sesi** dari emitter internal tanpa gate di ~25 file produksi (`[STUB]`, `[VISUAL]`, `[VER]`, `[MAP]`, `[CF-A]`, `[DRV]`, `[AUDIO]`, `[WH]`, `[RING]`, `[NT-SYSCALL-MISS]`, `[IPC]`, `MessageBox`).
- **Overhead CPU tersembunyi:** `trace_named_call` di `crates/linux-host/src/runtime/state.rs` tetap mengeksekusi `with_current_thread(|ctx| ctx.record_api_call(...))` pada setiap panggilan Win32 meski tracing mati.
- **Kode debug campur aduk dengan kode produksi:** logika trace, ring buffer panggilan, crash handler, dan formatter diagnostik tersebar di dalam file inti seperti `runtime/state.rs` (1.134 baris), `runtime/thread/context.rs` (973 baris), `kernel32/common.rs`, `platform/crash_handler.rs`, serta ~35 file lainnya.

**Tujuan utama Wave 1:**
1. Menjamin **NOL baris output debug** selama game berjalan normal ketika `DEBUG_INFO` tidak aktif (unset atau `!= "1"`), sekaligus menghilangkan overhead perekaman `call_ring` dan syscall `sys_write` di jalur normal.
2. Menyediakan **satu pintu opt-in tunggal `DEBUG_INFO=1`** yang menyalakan seluruh kanal debug secara serentak dan diwariskan ke semua child process.
3. **Memisahkan kode debug dari kode produksi** ke rumah modul `debug` terpusat per crate sehingga `runtime/state.rs`, `thread/context.rs`, `kernel32/common.rs`, dan seluruh subsistem Win32/Wayland tetap bersih dan mudah dirawat.

---

## 2. Goals, Non-Goals, & Anti-Goals

### Goals
- **Nol output debug default:** Menjalankan `dolphin-shadow <game.exe>` (dan seluruh child process-nya: shipping binary, CEF/browser helper, service, driver) tanpa `DEBUG_INFO=1` menghasilkan **0 byte** output debug pada `stderr` selama eksekusi normal.
- **Opt-in tunggal `DEBUG_INFO=1`:** Menjalankan `DEBUG_INFO=1 dolphin-shadow ...` menyalakan seluruh kanal diagnostik internal, `OutputDebugStringA/W`, `__wine_dbg_output`, `call_ring`, serta log DXVK & vkd3d-proton.
- **Pemisahan file debug:** Seluruh infrastruktur debug/trace/stub-log/call-ring/crash dipindah ke `crates/linux-host/src/debug/` dan `crates/wayland-runner/src/debug.rs`.
- **Nol overhead hot-path saat mati:** Cek `debug::is_enabled()` cukup 1 load atomik `Ordering::Relaxed` (`#[inline]`), dan seluruh formatting/syscall berada di helper `#[cold] #[inline(never)]`.
- **Penghapusan env debug ad-hoc lama:** Menghapus seluruh env terpisah (`WIN64_TRACE`, `WIN64_TRACE_HTTP`, `DS_ULW_LOG`, `DS_WINE_DBG`) serta sisa alamat lab hardcoded (`0x2000b0000` dkk. di `module_fls.rs:230`).

### Non-Goals
- Tidak mengubah/menghapus output `stdout` program console guest yang sah (`WriteFile(STD_OUTPUT_HANDLE)` / `WriteConsole*`, misalnya `PASS: dx12-smoke-present` pada `dx12_smoke.exe` dan fixture E2E).
- Tidak membungkam pesan error fatal startup CLI (`USAGE`, argumen tidak valid, file `.exe` tidak ditemukan, `/dev/ntsync` tidak tersedia, subcommand eksplisit `doctor` dan `inspect`).
- Tidak mengubah perilaku fatal crash handler (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS`) — laporan fatal crash tetap tercetak ke `stderr` jika proses benar-benar mati karena sinyal fatal; namun ketika `DEBUG_INFO` mati, `call_ring` kosong sehingga `[RING]` tidak membebani hot-path.
- Tidak menambah/mengubah implementasi fitur Win32 atau memangkas DLL/helper non-debug (itu lingkup Wave 2–4).

### Anti-Goals (Kegagalan Meski Kode Terkompilasi)
- Masih ada satu pun baris `[STUB]`, `[VISUAL]`, `[VER]`, `[MAP]`, `[CF-A]`, `[DRV]`, `[AUDIO]`, `[WH]`, `[ULW]`, `[IPC]`, `[RING]`, `OutputDebugString`, atau `info:` DXVK yang lolos ke `stderr` saat game dijalankan tanpa `DEBUG_INFO=1`.
- Memecah binary menjadi 2 build berbeda (release vs debug) sehingga user harus rebuild hanya untuk menyalakan `DEBUG_INFO=1`.
- Merusak test E2E `executable-runner` atau regresi pada WuWa (DX11/DX12), HSR, ZZZ, atau `dx12_smoke.exe`.

---

## 3. Pendekatan yang Dipertimbangkan (*Approaches*)

1. **Pendekatan 1 (Dipilih User): Modul `debug/` Terpusat per Layer + Runtime Switch `DEBUG_INFO=1`**
   - Memisahkan seluruh kode debug ke `crates/linux-host/src/debug/` (`#![no_std]`) dan `crates/wayland-runner/src/debug.rs` (`std`), dikendalikan oleh `AtomicBool` tunggal + `#[cold] #[inline(never)]` emitter.
   - **Trade-off:** Satu binary release siap pakai (`DEBUG_INFO=1` langsung aktif tanpa rebuild), seluruh kode debug selalu terverifikasi `clippy`, overhead runtime saat mati hanya 1 branch terprediksi; biaya tambahan hanya beberapa puluhan KiB di `.text.cold`.
2. **Pendekatan 2 (Ditolak): Modul `debug/` + Compile-Time Cargo Feature (`#[cfg(feature = "debug-info")]`)**
   - Menghilangkan seluruh string debug saat build release default.
   - **Alasan ditolak:** Memaksa user rebuild atau distribusi 2 binary berbeda untuk memakai `DEBUG_INFO=1`, serta memicu risiko *bitrot* pada cabang feature yang tidak aktif.
3. **Pendekatan 3 (Ditolak): Gate-Only di Tempat Tanpa Memindah File**
   - Hanya membungkus titik `eprintln!`/`sys_write` dengan `if is_debug_enabled()`.
   - **Alasan ditolak:** Tidak memisahkan file debug dari file produksi; `runtime/state.rs` (>1.100 baris) dan file inti lain tetap campur aduk.

---

## 4. Kontrak Perilaku `DEBUG_INFO` & Kompatibilitas CLI

### 4.1 Parsing Nilai `DEBUG_INFO`
- Fungsi murni di `windows-runtime` atau `linux-host::debug`:
  - `DEBUG_INFO=1` (persis `"1"`, atau juga menerima `"true"`? — **Keputusan desainer:** ketat `val == "1"` sesuai permintaan user; nilai kosong, `"0"`, atau tidak diset = **OFF**).
- Dibaca **sekali** saat inisialisasi runner (`wayland-runner/src/main.rs` dan `executable-runner/src/main.rs`) sebelum runtime/thread guest dimulai, lalu dipasang lewat `linux_host::debug::set_enabled(bool)`.
- Child process yang di-spawn via `spawner.rs` (`std::process::Command` tanpa `env_clear()`) otomatis mewarisi `DEBUG_INFO` dan env sidecar (`DXVK_LOG_LEVEL`, `VKD3D_DEBUG`).

### 4.2 Matriks Perilaku Default (`DEBUG_INFO` OFF) vs `DEBUG_INFO=1`

| Kanal / Sumber Output | Default (`DEBUG_INFO` OFF) | `DEBUG_INFO=1` |
|---|---|---|
| `[STUB]` (`stub_log.rs`) | **Mati** (0 output, tetap jalankan `apply_and_value` & return nilai ABI) | **Aktif** (deduplikasi first-call per simbol) |
| `[LOAD-MISS]` & `[PROC-MISS]` | **Mati** (kecuali `--trace-loader` eksplisit) | **Aktif** |
| `[CALL]` (`trace_named_call` / `trace_hot_call`) | **Mati** (juga **tidak** merekam `call_ring`) | Merekam `call_ring`; baris `[CALL]` tetap mengikuti `--trace-symbols`/`--trace-module` agar game 3D tidak tercekik jutaan baris/detik (§4.3) |
| `[VISUAL]`, `[GPU]`, `[vulkan-1]` (`vulkan/bridge.rs:512,576,679,771,808`) | **Mati** | **Aktif** |
| `[AUDIO]` (`wasapi.rs`) | **Mati** | **Aktif** |
| `[WH]` (`winhttp/{request,session,transport}.rs`) | **Mati** | **Aktif** |
| `[ULW]`, `[CURSOR]`, `[WL]` (`user32/{controls,input_cursor,state,window}.rs`) | **Mati** | **Aktif** |
| `[VER]`, `[MAP]`, `[CF-A]`, `[ACTCTX]`, `[RES-DLG]`, `[EXIT]`, `[PROC]`, `[SYNC]`, `[SCM]`, `[SCM-SVC]`, `[DEVIO]`, `[DEV]`, `[PIPE]`, `[LLA]`/`[LLW]`/`[GPA]`, `[EXC]`/`[EXC-R]`/`[EXC-R2]`, `[NTOPEN-MISS]`/`[NTCREATE-MISS]`, `[NTQIT]`, `[NT-SYSCALL-MISS]` | **Mati** | **Aktif** |
| `[DRV]`, `[DRV-CALL]`, `[DRV-PS]`, `[DRV-IRP]`, `[DRV-STUB]`, `[DIAG-STUB]` (`ntoskrnl/` & `image_loader.rs`) | **Mati** | **Aktif** (`log_drv` yang tadinya no-op kini terhubung ke `crate::debug::emit_fmt`) |
| `[IPC]` warning (`wayland-runner/src/main.rs:408`) & `MessageBox` stderr (`clipboard_timer.rs`) | **Mati** | **Aktif** |
| `OutputDebugStringA/W` (`kernel32/ext_path.rs`) | **Mati** (no-op langsung kembali tanpa baca string guest!) | **Aktif** (tulis ke `stderr`) |
| `__wine_dbg_output` (`ntdll/sync_io.rs`) | **Mati** (langsung return `0`) | **Aktif** (tulis ke `stderr`) |
| `_wassert` / `NtRaiseHardError` (`msvcrt/stdio_str_ext.rs`, `ntdll/process_info.rs`) | **Mati** (tetap jalankan efek samping / return status Win32 normal) | **Aktif** |
| Sidecar **DXVK** (`DXVK_LOG_LEVEL`) | Diset otomatis ke `none` (baik host env maupun guest PEB env) kecuali user eksplisit meng-override | Tidak dibungkam (bila tidak diset user, set default `info`) |
| Sidecar **vkd3d-proton** (`VKD3D_DEBUG`, `VKD3D_SHADER_DEBUG`) | Diset otomatis ke `none` kecuali user eksplisit meng-override | Tidak dibungkam (bila tidak diset user, set default `warn`) |
| Guest `WriteFile(STD_OUTPUT_HANDLE)` / `puts` | **Tetap normal** (bukan saluran debug) | **Tetap normal** |
| CLI subcommand `doctor`, `inspect`, `--wayland-check`, & error fatal startup (`USAGE`, file hilang, NTSync gagal) | **Tetap tercetak** | **Tetap tercetak** |
| Fatal crash & abnormal exit (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS`, `[MISSING]` trap exit 127, `[UNHANDLED]` di `kernel32/seh.rs` exit 1, `[ABORT]` `abort()`/`_amsg_exit()` di `msvcrt/memory_io.rs` exit 134/code) *(keputusan desainer)* | **Tetap tercetak** via `emit_fatal_bytes` (tanpa `[RING]` karena ring tidak direkam saat OFF) | **Tetap tercetak** lengkap bersama `[RING]` 32 panggilan terakhir |

### 4.3 Interaksi dengan Flag CLI `--trace-*` & Test E2E (Keputusan Desainer)
- Flag CLI eksplisit `--trace-loader`, `--trace-symbols`, dan `--trace-module=<csv>` **dipertahankan** karena diuji langsung oleh suite E2E `crates/executable-runner/tests/{e2e_cli_inspect,e2e_runtime_core,e2e_process_ipc_net}.rs`.
- **Pemisahan cakupan tegas (tanpa tumpang tindih):**
  - `--trace-loader` (`loader_trace_enabled()`) **hanya** mengaktifkan `[LOAD-MISS]` dan `[PROC-MISS]`. Di `wayland-runner/src/main.rs:235`, pisahkan `loader_trace` menjadi `if trace_loader` saja (bukan `trace_loader || trace_symbols`) agar `--trace-symbols` tidak membocorkan `[LOAD-MISS]`.
  - Seluruh 16 titik diagnostik non-fatal lainnya yang sebelumnya menumpang `is_loader_trace_enabled()` (`[EXIT]` + stack walk di `kernel32/common.rs`, `[LLA]`/`[LLW]`/`[GPA]` di `module_fls.rs`, `[PROC]`/`[EXIT]` di `ext_process.rs`/`ext_types.rs`, `[SYNC]` di `sync.rs`/`shared_sync.rs`, `[DEV]` di `time_file.rs`, `[SCM]`/`[DEVIO]` di `advapi32/scm.rs`, `[PIPE]` di `named_pipe/mod.rs`, `[EXC]`/`[EXC-R]`/`[EXC-R2]` di `seh_hw.rs`, `[NTOPEN-MISS]`/`[NTCREATE-MISS]` di `ntdll/file_section.rs`, `[NTQIT]` di `ntdll/mod.rs`) **dipindahkan ketat ke `crate::debug::is_enabled()` (`DEBUG_INFO=1` saja)**.
  - Saat `DEBUG_INFO=1` aktif: `loader_trace_enabled()` otomatis ikut `true` (`is_enabled() || LOADER_TRACE_ENABLED`), semua 16+ kategori diagnostik menyala, dan perekaman `call_ring` (32 panggilan terakhir, murah dan tanpa `sys_write`) ikut menyala.
  - Khusus baris `[CALL]` (mencetak setiap panggilan `kernel32`/`ntdll`/`user32` jutaan kali per detik): tetap mengikuti `TraceFilter` (`--trace-symbols` / `--trace-module=<csv>`) agar `DEBUG_INFO=1` pada game 3D tidak tercekik jutaan baris per detik.
- **Pembaruan 2 test E2E lama di `crates/executable-runner/tests/e2e_process_ipc_net.rs` *(keputusan desainer)*:**
  - `prefix_parent_and_child_process_fixture_passes_e2e` (baris 19–41) dan `seh_scm_and_device_io_passes_e2e` (baris 234–262) sebelumnya menguji perilaku lama di mana `[STUB]`, `[SCM]`, dan `[DEVIO]` tercetak tanpa opt-in.
  - Keduanya diperbarui menjadi **pengujian dua-mode** (selaras dengan pola `quiet` vs `traced` yang sudah ada di baris 175–225 file yang sama):
    1. Run default (tanpa `DEBUG_INFO=1`): pastikan `exit == 0`, `stdout` lulus, dan `stderr` **0 kemunculan** `[STUB]`/`[SCM]`/`[DEVIO]` (atau kosong).
    2. Run dengan `DEBUG_INFO=1`: pastikan `[STUB] wldap32.dll!#14` (tepat 1 kali), `[SCM]`, dan `[DEVIO]` tercetak sesuai ekspektasi.
- Seluruh env debug ad-hoc lama (`WIN64_TRACE`, `WIN64_TRACE_HTTP`, `DS_ULW_LOG`, `DS_WINE_DBG`) **dihapus total** dan digantikan oleh `DEBUG_INFO=1`.

---

## 5. Arsitektur Pemisahan File Debug

### 5.1 `crates/linux-host/src/debug/` (Baru — `#![no_std]`)
Semua infrastruktur diagnostik `linux-host` dipusatkan dalam satu folder modul:

- **`crates/linux-host/src/debug/mod.rs`**
  - `static DEBUG_INFO_ENABLED: AtomicBool = AtomicBool::new(false);`
  - `#[inline] pub fn is_enabled() -> bool`
  - `pub fn set_enabled(enabled: bool)`
  - `pub fn parse_debug_info_env(val: &[u8]) -> bool` (mengembalikan `val == b"1"`)
  - `#[cold] #[inline(never)] pub fn emit_bytes(bytes: &[u8])` — menulis ke `FileDescriptor::STANDARD_ERROR` hanya jika `is_enabled()` (dan helper `emit_fatal_bytes` khusus crash/trap fatal yang selalu menulis).
  - `#[cold] #[inline(never)] pub fn emit_fmt(args: core::fmt::Arguments<'_>)` — memformat ke `StackWriter` (`SmallVec<[u8; 256]>`) lalu tulis ke `stderr` hanya bila `is_enabled()`.
  - Makro internal `debug_emit!(...)` yang mengevaluasi `if $crate::debug::is_enabled()` **sebelum** menyusun `format_args!` agar nol biaya saat mati.
  - Re-export bersih untuk `trace`, `stub_log`, `call_ring`, `crash`.
- **`crates/linux-host/src/debug/trace.rs`**
  - Pindahan dari `runtime/state.rs` (baris ~909–1085): `TRACE_ALL`, `TRACE_ENABLED`, `LOADER_TRACE_ENABLED`, `TRACE_MODULE_CSV`, `install_loader_trace_mode`, `loader_trace_enabled`, `install_trace_filter`, `trace_matches_module`, `emit_load_miss`, `emit_proc_miss`, `trace_named_call`, `trace_hot_call`, `trace_call`.
  - Perbaikan performa penting: di `trace_named_call`, cek `if !is_enabled() && !TRACE_ENABLED.load(Ordering::Relaxed) { return; }` **sebelum** menyentuh `with_current_thread(|ctx| ctx.record_api_call(...))`!
  - `loader_trace_enabled()` mengembalikan `is_enabled() || LOADER_TRACE_ENABLED.load(Ordering::Relaxed)`.
  - Dampak positif tambahan: memotong `runtime/state.rs` dari 1.134 baris turun ke ~940 baris (di bawah batas hard cap 1.000 baris!).
- **`crates/linux-host/src/debug/stub_log.rs`**
  - Pindahan dari `crates/linux-host/src/runtime/traced_stub.rs`.
  - `log_traced_stub_once` langsung return `false` tanpa swap/write bila `!crate::debug::is_enabled() && !trace_matches_module(dll)`.
  - `define_traced_stub!` tetap diekspor di root crate (`linux_host::define_traced_stub!`) agar tidak memutus panggilan di puluhan file stub.
- **`crates/linux-host/src/debug/call_ring.rs`**
  - Pindahan tipe `ApiCallRecord`, `CallRing` (kapasitas 32), `record_api_call`, `format_call_ring_into`, `dump_call_ring_to_stderr`, `ring_push_bytes`, dan `ring_push_hex_u64` dari `crates/linux-host/src/runtime/thread/context.rs`.
  - `ThreadContext` cukup menyimpan 1 field `call_ring: crate::debug::CallRing` (memotong ~120 baris kode debug dari `thread/context.rs`).
  - `dump_call_ring_to_stderr` di titik non-fatal (`advapi32/scm.rs:140`) hanya dijalankan jika `crate::debug::is_enabled()`. Di titik crash fatal (`debug/crash.rs`, `kernel32/seh.rs:861`, `msvcrt/memory_io.rs:397,499`), `dump_call_ring_to_stderr` otomatis aman tanpa output saat `DEBUG_INFO` OFF karena `call_ring` tidak merekam entri apa pun (total = 0 → 0 byte).
- **`crates/linux-host/src/debug/crash.rs`** (plus `crash_format.rs` bila perlu agar tetap <= 600 baris per file)
  - Pindahan dari `crates/linux-host/src/platform/crash_handler.rs` (987 baris — direkomendasikan dipecah menjadi `crash.rs` untuk signal handler/altstack/module-snapshot + `crash_format.rs` untuk formatting register/backtrace agar di bawah soft target 600 baris).
  - Juga memindahkan helper diagnostik stack-walk `ExitProcess` dari `kernel32/common.rs:518-560` ke `debug/crash.rs` atau `debug/trace.rs` (dijalankan **hanya** saat `crate::debug::is_enabled()`, bukan pada `--trace-loader`).
  - `platform/mod.rs` dapat menghapus atau memindahkan seluruh referensi langsung ke `debug::crash`.

### 5.2 `crates/wayland-runner/src/debug.rs` (Baru — `std`)
Satu modul terpusat di `wayland-runner`:
- `pub(crate) fn init_from_env() -> bool`:
  - **Wajib dipanggil di awal `main.rs` secara ketat SEBELUM thread apa pun dibuat** (termasuk sebelum `PeerServerGuard::start`, Wayland/Vulkan/PipeWire init, atau thread guest) agar pemanggilan `unsafe { std::env::set_var(...) }` 100% aman di Rust Edition 2024.
  - Membaca `std::env::var_os("DEBUG_INFO")`, mengecek persis `== "1"`.
  - Memanggil `linux_host::debug::set_enabled(enabled)`.
  - Mengonfigurasi env sidecar grafis sebelum thread guest / Vulkan dibuat:
    - Jika `!enabled`: set `DXVK_LOG_LEVEL=none`, `VKD3D_DEBUG=none`, `VKD3D_SHADER_DEBUG=none` (hanya jika belum diset secara eksplisit oleh user), baik pada `std::env` host maupun tabel env guest (`linux_host::win32::kernel32::set_env_value`).
    - Jika `enabled`: jika belum diset user, set `DXVK_LOG_LEVEL=info` dan `VKD3D_DEBUG=warn` agar log Vulkan/DX11/DX12 ikut tampil saat `DEBUG_INFO=1`.
- `#[inline] pub(crate) fn is_enabled() -> bool` (meneruskan ke `linux_host::debug::is_enabled()`).
- `#[cold] #[inline(never)] pub(crate) fn emit_line(args: std::fmt::Arguments<'_>)` — menulis ke `stderr` hanya bila `is_enabled()`.
- Makro `debug_log!(...)` yang menggantikan seluruh `eprintln!` debug di:
  - `crates/wayland-runner/src/main.rs` (`[IPC] warning`)
  - `crates/wayland-runner/src/backend/vulkan/bridge.rs` (`[VISUAL]`, `[GPU]` baris 679, `[vulkan-1]` baris 771 & 808)
  - `crates/wayland-runner/src/win32/ole/wasapi.rs` (`[AUDIO]`)
  - `crates/wayland-runner/src/win32/winhttp/{request,session,transport}.rs` (`[WH]`, hapus `WIN64_TRACE_HTTP` & `OnceLock`)
  - `crates/wayland-runner/src/win32/user32/{controls,input_cursor,state,window,clipboard_timer}.rs` (`[ULW]`, hapus `WIN64_TRACE` & `DS_ULW_LOG`)

### 5.3 `crates/executable-runner/src/main.rs`
- Perbarui `_start()` (`main.rs:351-358`) untuk menghitung `envp` (`lea rdx, [rsp + rdi*8 + 16]`) **sebelum** `and rsp, -16` (krusial agar `rsp` asli kernel tidak hilang) dan meneruskannya sebagai parameter ke-3 `envp: *const *const u8` pada `runner_main(argc, argv, envp)`.
- Saat startup di `runner_main`, telusuri `envp` hingga sentinel null, cek entri `DEBUG_INFO=...` menggunakan `linux_host::debug::parse_debug_info_env`, dan panggil `linux_host::debug::set_enabled(true)` sebelum menjalankan PE.
- Error fatal (`report_host_error`, `USAGE`) dan output subcommand `inspect` tetap bekerja identik.

### 5.4 Pembersihan Khusus di `crates/linux-host`
- `kernel32/ext_path.rs`: `k32_output_debug_string_a` & `k32_output_debug_string_w` langsung return lebih awal jika `!crate::debug::is_enabled()` (tanpa membaca string UTF-16/ANSI dari memori guest!).
- `ntdll/sync_io.rs`: `ntdll_wine_dbg_output` langsung cek `crate::debug::is_enabled()` (menghapus static `ENABLED` lokal dan cek `DS_WINE_DBG`/`DXVK_LOG_LEVEL`).
- `kernel32/module_fls.rs:230`: hapus kondisi alamat lab hardcoded `module == 0x2000b0000 || module == 0x207810000 || module == 0x207820000`; ganti dengan `debug_emit!` generik bila `crate::debug::is_enabled()`.
- `win32/ntoskrnl/mod.rs:430`: ganti `fn log_drv(_args: ...) {}` agar meneruskan ke `crate::debug::emit_fmt(args)` saat `crate::debug::is_enabled()`.
- Ganti seluruh `sys_write(STANDARD_ERROR, ...)` **dan `sys_write(FileDescriptor::from_raw(2), ...)`** diagnostik non-fatal di `kernel32/stubs_actctx.rs:50-56` (`[ACTCTX]`), `kernel32/resources.rs:133-167` (`[RES-DLG]`), `kernel32/common.rs:568`, `misc/os_support.rs` (`[VER]`), `kernel32/ext_mapping.rs` (`[MAP]`), `kernel32/time_file.rs` (`[CF-A]`, `[DEV]`), `runtime/image_loader.rs` (`[DRV]`), `platform/nt_syscall_trap.rs` (`[NT-SYSCALL-MISS]`), `advapi32/scm.rs` (`[SCM]`, `[DEVIO]`), `ipc/shared_sync.rs` (`[SYNC]`), `ipc/named_pipe/mod.rs` (`[PIPE]`), `kernel32/{ext_process,ext_types,sync,seh_hw}.rs`, `ntdll/{file_section,mod,process_info}.rs` (termasuk `ntdll/mod.rs:265`), dan `msvcrt/stdio_str_ext.rs` agar semuanya memakai `debug_emit!` / `crate::debug::is_enabled()`.
- Khusus 2 titik crash fatal yang langsung mematikan proses: `[UNHANDLED]` di `kernel32/seh.rs:861` (`sys_exit_group(1)`) dan `[ABORT]` (`abort()` / `_amsg_exit()`) di `msvcrt/memory_io.rs:397,499` (`sys_exit_group(134/code)`) menggunakan `crate::debug::emit_fatal_bytes` (selalu tercetak saat crash fatal; `[RING]` otomatis kosong saat `DEBUG_INFO` OFF). *(Perhatian batas ukuran: `msvcrt/memory_io.rs` saat ini 992 baris produksi — jaga agar tidak melebihi hard cap 1.000 baris.)*
- Sinkronisasi dokumentasi: perbarui peta direktori kanonik `AGENTS.md` §10 untuk mencantumkan `linux-host/src/debug/` dan `wayland-runner/src/debug.rs`.

---

## 6. Strategi Pengujian & Verifikasi (TDD + Gate `AGENTS.md`)

1. **Unit Tests (TDD RED → GREEN, bebas race paralel di `linux-host`):**
   - Karena `cargo test -p linux-host` berjalan paralel antar-thread (`AGENTS.md` §6 melarang ketergantungan state global bersama), uji logika inti lewat helper pure `log_traced_stub_once_with_enabled(enabled: bool, ...)` dan serialisasi setiap test yang memutasi global `DEBUG_INFO_ENABLED` memakai `#[cfg(test)]` `FutexLock` + RAII restore guard. Perbarui pula test lama di `stub_log.rs` (eks `traced_stub.rs:120`) yang sebelumnya mengasumsikan `log_traced_stub_once` aktif secara default.
   - `debug_parse_env_accepts_only_literal_one`: `"1"` → `true`; `""`, `"0"`, `"2"`, `"true"` → `false`.
   - `debug_disabled_suppresses_stub_log_and_call_ring`: saat disabled, `log_traced_stub_once` mengembalikan `false` tanpa mengubah flag `seen` (sehingga jika nanti diaktifkan, first-call tetap tercatat) dan `trace_named_call` tidak menambah `call_ring_seq`.
   - `debug_enabled_records_call_ring_and_emits_stub_once`: saat enabled, `log_traced_stub_once` mengembalikan `true` lalu `false` pada panggilan kedua, dan `trace_named_call` mengisi `CallRing`.
   - `debug_output_debug_string_noop_when_disabled`: `OutputDebugStringA/W` tidak membaca/menulis saat `DEBUG_INFO` mati (termasuk dengan pointer null/valid).
   - `debug_sidecar_env_mutes_dxvk_and_vkd3d_when_disabled`: helper pure di `wayland-runner/src/debug.rs` memastikan `DXVK_LOG_LEVEL=none`, `VKD3D_DEBUG=none`, `VKD3D_SHADER_DEBUG=none` diset saat mati (kecuali sudah di-override user) dan `info`/`warn` saat `DEBUG_INFO=1`.
2. **Audit Statis Nol Kebocoran `stderr`:**
   - Grep seluruh `crates/*/src/**` (non-test): pastikan **0** kemunculan `eprintln!`, `eprint!`, `sys_write(STANDARD_ERROR, ...)`, maupun **`FileDescriptor::from_raw(2)`** di luar modul `debug/` dan handler error fatal CLI/crash (`debug/crash.rs`, `[MISSING]` trap, `kernel32/seh.rs` `[UNHANDLED]`, `msvcrt/memory_io.rs` `[ABORT]` lewat `emit_fatal_bytes`)!
   - Pastikan 0 kemunculan `WIN64_TRACE`, `WIN64_TRACE_HTTP`, `DS_ULW_LOG`, `DS_WINE_DBG` di kode produksi.
3. **Gerbang Wajib `AGENTS.md`:**
   - `cargo clippy --workspace --all-targets -- -D warnings` = 0 warnings.
   - `cargo +nightly miri test -p portable-executable -p windows-runtime` = PASS penuh.
   - Seluruh unit & integration test workspace lulus (`wayland-runner` dijalankan dengan `-- --test-threads=1`).
4. **Verifikasi Live Game:**
   - Jalankan `dx12_smoke.exe` tanpa `DEBUG_INFO`: `stdout` = `PASS: dx12-smoke-present`, **`stderr` = 0 byte**.
   - Jalankan WuWa DX11 tanpa `DEBUG_INFO`: `stderr` = **0 baris** (bahkan saat masuk 3D login/world); jalankan ulang dengan `DEBUG_INFO=1`: log `[STUB]`, `[VISUAL]`, `[AUDIO]`, DXVK, dll. muncul lengkap.

---

## 7. Keputusan yang Ditinggalkan ke Builder (Implementer)
- Pemecahan internal file di dalam `crates/linux-host/src/debug/` (mis. memisah `crash.rs` + `crash_format.rs`) selama setiap file mematuhi soft target `<= 600` dan hard cap `<= 1.000` baris produksi.
- Penyesuaian detail urutan import/re-export internal (`crate::debug::*`) agar semua crate dan test yang ada tetap terkompilasi bersih tanpa `#[allow]`.
- Lokasi helper murni test untuk konfigurasi env sidecar di `wayland-runner/src/debug.rs` agar deterministik tanpa memodifikasi env proses paralel antar test.
