# Dolphin-Shadow — Spesifikasi Desain Milestone 2: DXVK (DX11) & Windowing Wayland-Only

> **Status:** Disetujui & Dikunci (keputusan 1A, 2A, 3A + default `dx11_triangle_test.exe` dikonfirmasi user)
> **Lokasi Workspace:** `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (terisolasi penuh dari `dolphin-proton`)
> **Baseline:** Commit `bcdcfe3` (`main`, Milestone 1 selesai: 104 simbol host, 121/121 test, 58/58 Miri, Clippy `-D warnings` bersih, `win64-runner` statis `348K`)
> **Tanggal:** 2026-12-29
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

---

## 1. Tujuan & Arah Arsitektur

Milestone 2 (**M2**) membuktikan **rendering DX11 nyata menggunakan DXVK Windows asli (`dxgi.dll` + `d3d11.dll`) di atas desktop Wayland** tanpa X11 dan tanpa menulis ulang shader compiler `DXBC`/`DXIL` → `SPIR-V`. Target akhir M2 adalah **0 simbol hilang** untuk `dxgi.dll` dan `d3d11.dll` DXVK asli serta **tampilnya frame segitiga DX11 pertama** di compositor Wayland.

Milestone 2 sekaligus menyiapkan arsitektur modular yang langsung menjadi landasan **Milestone 3 (M3)** menuju **`StarRail.exe`** (Honkai: Star Rail, Unity DX11), berdasarkan hasil inspeksi read-only langsung di mesin pengembangan:
- **`dxgi.dll` (5.1 MB):** `74 ready, 125 missing` (`exports=5, tls=present, pdata=7653`).
  - `KERNEL32.dll` (18 sisa), `msvcrt.dll` (56 sisa — catatan: `_fileno` muncul **2 kali** di tabel impor), `USER32.dll` (25), `GDI32.dll` (13), `ADVAPI32.dll` (6), `SETUPAPI.dll` (4), `VERSION.dll` (3).
- **`d3d11.dll` (7.0 MB):** `78 ready, 122 missing` (`exports=4, tls=present, pdata=10971`).
  - `KERNEL32.dll` (17 sisa), `msvcrt.dll` (53 sisa — `_fileno` muncul **2 kali**), `USER32.dll` (21), `GDI32.dll` (21), `ADVAPI32.dll` (5), `SETUPAPI.dll` (4), `dxgi.dll` (1: `CreateDXGIFactory1`).
- **`StarRail.exe` (669K, target M3):** `41 ready, 33 missing` (`exports=2, tls=none, pdata=311`).
- **`UnityPlayer.dll` (38M, target M3):** `76 ready, 526 missing` di 23 DLL (`exports=1, tls=present, pdata=107339`).

Lingkungan host terverifikasi: `WAYLAND_DISPLAY=wayland-1`, `XDG_RUNTIME_DIR=/run/user/1000`, `/dev/ntsync`, `libvulkan.so.1.4.370`, `libwayland-client.so.0.26.0`, `libpipewire-0.3.so.0.1612.0`.

---

## 2. Target (Goals), Non-Goals, dan Anti-Goals

### Target Milestone 2 (Goals)
1. **Perkakas Diagnostik Cepat (`Wave 2A`):**
   - Crash backtrace simbolik berbasis `rt_sigaction` + `sigaltstack` saat `SIGSEGV`/`SIGILL`/`SIGFPE` (mencetak nama modul + `+0xRVA` via lookup alamat modul M1 serta nilai register inti dari `ucontext_t`).
   - Filter pelacakan panggilan per modul (`--trace-module=dxgi,d3d11` atau daftar dipisah koma, mendukung nama pendek tanpa `.dll` maupun huruf besar/kecil).
2. **Penuntasan Seluruh Impor DXVK `dxgi.dll` & `d3d11.dll` (`Wave 2A`):**
   - `KERNEL32.dll` sisa (18 di `dxgi.dll`, 17 di `d3d11.dll` — total 21 unik):
     - Bersama: `FormatMessageA`, `GetSystemInfo`, `GetSystemTimeAsFileTime`, `GetTimeZoneInformation`, `IsDBCSLeadByteEx`, `LocalFree`, `ResumeThread`, `RtlUnwindEx`, `SetThreadPriority`, `SleepConditionVariableCS`, `SwitchToThread`, `TryEnterCriticalSection`, `WaitForSingleObjectEx`, `WideCharToMultiByte`.
     - Tambahan: `DeleteFileW`, `GetModuleFileNameA`, `GetTempFileNameW`, `GetTempPathW`, `DeviceIoControl`, `GetSystemDirectoryA`, `ProcessIdToSessionId`.
   - `msvcrt.dll` sisa (56 entri di `dxgi.dll`, 53 di `d3d11.dll` — **wajib tidak mengasumsikan simbol impor unik karena `_fileno` muncul dua kali**):
     - Memori & string: `memchr`, `memcmp`, `memcpy`, `memmove`, `memset`, `strchr`, `strcmp`, `strlen`, `strncmp`, `strncpy`, `strtoul`, `_strtoui64`, `wcscmp`, `wcslen`, `towlower`, `towupper`.
     - I/O & descriptor: `__iob_func`, `_fdopen`, `_filelengthi64`, `_fileno`, `_get_osfhandle`, `_lseeki64`, `_read`, `_write`, `_wfopen_s`, `fgetpos`, `fputc`, `fputs`, `fputwc`, `fseek`, `fsetpos`, `ftell`, `fwprintf`, `getc`, `getwc`, `putc`, `putwc`, `setvbuf`, `ungetc`, `ungetwc`, `vfprintf`.
     - Locale/CRT/math: `___lc_codepage_func`, `___mb_cur_max_func`, `__setusermatherr`, `_amsg_exit`, `getenv`, `iswctype`, `ldexp`, `localeconv`, `setlocale`, `strcoll`, `strerror`, `strftime`, `strxfrm`, `wcscoll`, `wcsftime`, `wcsxfrm`.
   - Modul builtin minimal tambahan untuk DXVK:
     - `ADVAPI32.dll` (6): `AllocateLocallyUniqueId`, `RegCloseKey`, `RegNotifyChangeKeyValue`, `RegOpenKeyExA`, `RegQueryValueExA`, `RegQueryValueExW`.
     - `SETUPAPI.dll` (4): `SetupDiEnumDeviceInterfaces`, `SetupDiGetClassDevsW`, `SetupDiGetDeviceInterfaceDetailW`, `SetupDiOpenDevRegKey`.
     - `VERSION.dll` (3): `GetFileVersionInfoA`, `GetFileVersionInfoSizeA`, `VerQueryValueA`.
   - **Keputusan 1A (SEH / `CONTEXT`):** Migrasikan `RtlCaptureContext`/`RtlVirtualUnwind`/`RaiseException` ke struct **`CONTEXT` penuh (`1232` byte fixed-width, `#[repr(C, align(16))]`)** + `const` `size_of`/`offset_of!` asserts (`Rip` di `0xF8`, `Rsp` di `0x98`, `Rbp` di `0xA0`, `ContextFlags` di `0x30`, `Xmm0..Xmm15` di `0x1A0..0x29F`) dan implementasikan **`RtlUnwindEx` frame-only** di Wave 2A agar tidak ada risiko pencampuran layout 144B vs 1232B. Dispatch 2-fase `EHANDLER`/`UHANDLER` (`__C_specific_handler`) ditunda sampai Wave 2C benar-benar menemui exception C++ dari DXVK.
3. **Hook `ThreadSpawner` Pluggable di `linux-host` (`Wave 2B`):**
   - Menambahkan trait/hook `ThreadSpawner` agar:
     - `win64-runner` statis (`crates/executable-runner`) tetap memakai raw Linux `clone()` (nol `libc`).
     - `win64-wayland-runner` (`crates/wayland-runner`) membuat thread guest lewat `std::thread` / `pthread_create` (menginisialisasi `FS`/TCB glibc dengan benar sebelum memanggil `libvulkan.so.1` / `libwayland-client.so.0`), lalu memasang `GS` ke `HostTebPage`.
4. **Crate Baru `crates/wayland-runner` (`win64-wayland-runner`) & Windowing Wayland-Only (`Wave 2B`):**
   - **Keputusan 2A:** Menggunakan **`dlopen("libwayland-client.so.0")` langsung + tabel `wl_interface` statis minimal** di dalam `crates/wayland-runner` (tanpa dependensi crate `wayland-client`/`wayland-protocols`, offline-clean, kontrol ABI fixed-width penuh, dan menjamin `wl_display*` serta `wl_surface*` adalah pointer asli yang aman diterima ICD Vulkan Mesa/AMD/NVIDIA).
   - **Validasi XML Protokol:** Signature pesan `xdg_wm_base`, `xdg_surface`, `xdg_toplevel`, dan setiap pemanggilan `wl_proxy_marshal_flags` wajib dicocokkan langsung dengan berkas XML `wayland`/`wayland-protocols` yang terpasang di mesin agar nol mismatch ABI maupun salah versi interface.
   - Mendukung `wl_compositor`, `xdg_wm_base`/`xdg_toplevel`, `wl_seat` (minimal bind/listener dasar tanpa antrean Win32), serta `wl_output` untuk ukuran layar. Aktivasi `zwp_relative_pointer_manager_v1` dan `zwp_pointer_constraints_v1` ditunda ke **Wave 3C** saat kamera 3D HSR membutuhkannya.
   - **Keputusan 3A:** Memetakan **25 simbol `USER32.dll` DXVK** + `wl_display` roundtrip/configure internal di `CreateWindowExW` dan `vkQueuePresentKHR`, serta **`GDI32.dll` (21 simbol, termasuk `D3DKMT*`)**. Antrean event `wl_seat` → `WndProc` dan API message loop (`PeekMessageW`/`GetMessageW`/`DispatchMessageW`/`ShowWindow`) ditunda ke **Wave 3B/3C**.
5. **Jembatan Vulkan `vulkan-1.dll` & Frame Segitiga DX11 Pertama (`Wave 2C`):**
   - Mendaftarkan `vulkan-1.dll` sebagai modul virtual host via `BuiltinModuleRegistry` M1 di dalam `crates/wayland-runner`.
   - Meneruskan fungsi Vulkan ke `libvulkan.so.1` *in-process* (zero IPC latency) sambil memetakan ekstensi & pemanggilan:
     - `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` pada `vkEnumerateInstanceExtensionProperties` dan `vkCreateInstance`.
     - `vkCreateWin32SurfaceKHR` (`HWND` → lookup `(wl_display*, wl_surface*)` asli) → `vkCreateWaylandSurfaceKHR`.
     - `vkGetPhysicalDeviceWin32PresentationSupportKHR` → `vkGetPhysicalDeviceWaylandPresentationSupportKHR`.
   - Memastikan **`dxgi.dll` dan `d3d11.dll` dimuat bersama secara benar** melalui `ModuleLoader` M1 sehingga `d3d11.dll` berhasil menyelesaikan impor `dxgi.dll!CreateDXGIFactory1`.
   - Target bukti konkret M2 (**keputusan default disetujui user**): fixture `dx11_triangle_test.exe` dibangun dengan pipeline freestanding **`clang --target=x86_64-pc-windows-msvc -ffreestanding /nodefaultlib` + `lld-link` + `llvm-dlltool`** (tanpa `mingw-w64`/`dxc`/Wine), definisi COM vtable DX11 minimal (`IDXGIFactory1`, `ID3D11Device`, `ID3D11DeviceContext`, `IDXGISwapChain`), dan **bytecode DXBC VS/PS ter-embed yang lengkap dan valid (chunk `ISGN`/`OSGN`/`SHDR` + MD5 checksum DXBC valid)** agar lolos parser DXBC DXVK. Fixture memuat DXVK `d3d11.dll` + `dxgi.dll` asli dan **menampilkan N frame segitiga DX11 di window Wayland nyata** lalu keluar bersih.

### Di Luar Lingkup Milestone 2 (Non-Goals — Ditunda ke M3)
- Memuat/menjalankan `StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, dan `mhypbase.dll`.
- `CreateProcessW` + emulasi parent process `steam.exe` (opt-in tanpa IPC).
- `ws2_32.dll`, HTTPS/TLS dengan CA sistem Linux, dan flag opt-in `BLOCK_FIRST_REQ=1`.
- `crypt32.dll` / `wintrust.dll` dan flag opt-in `STUB_WINTRUST=1`.
- Prefix tipis penuh (`drive_c/`, mapping drive DOS non-`Z:`, sync folder `Fonts/`, shader cache DXVK).
- Input controller XInput (`evdev`/`hidraw`, tanpa DirectInput) dan audio **PipeWire**.
- DX12 (`vkd3d-proton`), X11/XWayland fallback, Fsync/Esync, WoW64 32-bit.

### Anti-Goals
- Menggunakan objek raw Unix socket buatan sendiri sebagai pengganti pointer `wl_display*`/`wl_surface*` untuk `vkCreateWaylandSurfaceKHR` (akan crash di ICD Mesa/AMD/NVIDIA).
- Membuat thread guest yang memanggil `libvulkan.so.1`/`libwayland-client.so.0` dengan raw `clone()` tanpa inisialisasi `FS`/TCB glibc.
- Memasukkan dependensi `libc`, `std`, `libvulkan`, atau `libwayland-client` ke 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`).
- Mengubah atau menyalin kode dari repositori saudara `dolphin-proton`.
- Mengasumsikan simbol impor selalu unik di dalam satu DLL (contoh nyata: `_fileno` muncul 2× pada `dxgi.dll` dan `d3d11.dll`).
- Melanggar `AGENTS.md`: ada kata `dolphin`/`shadow` di luar baris header copyright, `#[allow(...)]`, `dead_code`, `.unwrap()`/`.expect()`, `usize`/`isize` di struct ABI/`extern "win64"`, atau blok `unsafe` tanpa `// SAFETY:`.

---

## 3. Pendekatan yang Dipertimbangkan (Approaches)

| Pendekatan | Cara Kerja | Trade-off | Status |
|---|---|---|---|
| **Opsi A: Sidecar + shared-memory ring buffer** | Proses terpisah memanggil `libvulkan.so.1` & `libwayland-client.so.0`; `win64-runner` tetap `#![no_std]` statis tunggal dan berkomunikasi lewat shm ring buffer. | Kompleksitas sangat tinggi (harus membungkus ratusan tipe/pointer Vulkan lintas proses); rawan bottleneck frame time & bug sinkronisasi di game 3D seperti HSR. | **Ditolak** |
| **Opsi B: Crate binary grafis terpisah (`crates/wayland-runner`)** | `win64-wayland-runner` memakai `libvulkan.so.1` & `libwayland-client.so.0` *in-process* dan menyuntikkan `ThreadSpawner` (berbasis `std::thread`/`pthread_create`) + modul builtin `vulkan-1.dll`/`USER32.dll`/`GDI32.dll` ke `linux-host`. Empat crate inti tetap 100% `#![no_std]`, bebas `libc`, dan lulus Miri; `win64-runner` statis `348K` tetap utuh. | Ada binary kedua yang terhubung dinamis ke `libvulkan.so.1`/`libwayland-client.so.0`/`libc`, namun latensi Vulkan **nol IPC**, paling cepat dibangun, dan pointer Wayland asli aman untuk semua ICD GPU. | **Dipilih (keputusan user)** |

---

## 4. Batasan Teknis & Desain Komponen

### 4.1 Batas Ketat Crate & Isolasi `#![no_std]`
```text
crates/
├── portable-executable/   # #![no_std], nol libc, Miri-verified (tetap utuh)
├── windows-runtime/       # #![no_std], nol libc, Miri-verified (tambah struct CONTEXT 1232B, registri M2, helper trace filter)
├── linux-host/            # #![no_std], nol libc (tambah ThreadSpawner trait, crash backtrace rt_sigaction, --trace-module, KERNEL32/msvcrt/ADVAPI32/SETUPAPI/VERSION)
├── executable-runner/     # #![no_std], #![no_main], statis ~350K, pakai raw clone() default (win64-runner)
└── wayland-runner/        # BARU: crate binary grafis terpisah (win64-wayland-runner), pakai std/libc + libwayland-client.so.0 + libvulkan.so.1
```
- `Cargo.toml` workspace menambahkan `"crates/wayland-runner"` ke `members`, **tetapi** `win64-runner` dan 3 crate pustaka inti tidak boleh bergantung pada `wayland-runner`, `libc`, `libvulkan`, maupun `libwayland-client`.
- **Aturan `AGENTS.md` tetap berlaku penuh di `crates/wayland-runner`:** header copyright exact di baris 1, nol `dolphin`/`shadow`, nol `#[allow(...)]`, nol `dead_code`, nol `.unwrap()`/`.expect()`, `// SAFETY:` di atas setiap blok `unsafe`, Linux kernel-doc, dan struct ABI fixed-width dengan compile-time `size_of`/`offset_of!` asserts.

### 4.2 `ThreadSpawner` Pluggable di `linux-host`
- `thread_manager.rs` memisahkan *logika lifecycle TEB/TLS/FLS/done_event* dari *mekanisme pembuatan thread OS*:
  ```rust
  pub struct SpawnedThreadHandle {
      pub os_handle: *mut u8,
      pub join_fn: Option<unsafe extern "C" fn(*mut u8)>,
  }

  pub trait ThreadSpawner: Send + Sync {
      fn spawn(
          &self,
          entry: extern "C" fn(*mut u8) -> !, // atau i32/() untuk pthread/std::thread
          arg: *mut u8,
          cb: NonNull<ThreadControlBlock>,
      ) -> Result<SpawnedThreadHandle, HostError>;
  }
  ```
- **Implementasi default (`RawCloneSpawner` di `linux-host`):** mempertahankan mekanisme `clone` + `CLONE_CHILD_CLEARTID` + guard-paged stack + `sys_exit_thread` milik M1 untuk `win64-runner`.
- **Implementasi grafis (`PosixThreadSpawner` di `crates/wayland-runner`):** membuat thread menggunakan `pthread_create` atau `std::thread::Builder::spawn` sehingga `FS`/TCB glibc terinisialisasi penuh sebelum kode thread berjalan, lalu di dalam trampoline memanggil `ThreadContext::install_gs()` ke `HostTebPage` (tanpa menyentuh `FS`!), mengeksekusi `THREAD_ATTACH` + `start_routine` + `THREAD_DETACH` + `FLS` destructors + `mark_exited` + `set_event_raw(done_event)`, dan keluar lewat **return normal** (bukan `sys_exit_thread` mentah!) agar glibc membersihkan TLS-nya dengan aman. `ThreadControlBlock` menunggu `join_fn` sebelum melepaskan `ThreadContext`/stack metadata.
- **Catatan `win64-wayland-runner` main thread:** main thread sudah berjalan di atas TCB glibc, sehingga cukup memasang `GS` ke `HostTebPage` seperti biasa.

### 4.3 Perkakas Diagnostik (`Wave 2A`)
- **Crash backtrace (`crates/linux-host/src/crash_handler.rs`):**
  - Registrasi `rt_sigaction` (dengan `SA_SIGINFO | SA_ONSTACK`) untuk `SIGSEGV` (11), `SIGILL` (4), `SIGFPE` (8), dan `SIGBUS` (7), plus `sigaltstack` berukuran minimal `64 KiB` per proses (dan per thread bila perlu).
  - Saat sinyal terjadi: membaca `RIP`, `RSP`, `RBP`, `RAX..R15`, dan `si_addr` dari `ucontext_t`/`siginfo_t` Linux x86-64 (layout fixed-width + `const` assertion).
  - Menjalankan lookup modul **async-signal-safe** (snapshot tabel rentang `(base, size, name)` statis/atomik tanpa mengambil `FutexLock`!) untuk mencetak baris `<nama_modul>+0x<RVA>` diikuti dump register lalu `sys_exit_group(128 + sig)`.
- **Filter `--trace-module=<daftar>` (`windows-runtime` + `linux-host` + CLI):**
  - `TraceFilter` (Miri-pure di `windows-runtime`, `SmallVec<[SmallVec<[u8; 32]>; 8]>`): mendukung `Disabled`, `All` (`--trace-symbols`), dan `Modules(...)` (`--trace-module=dxgi,d3d11`).
  - Normalisasi lowercase ASCII dan abaikan sufiks `.dll` sehingga `--trace-module=DXGI,d3d11.dll` cocok terhadap `dxgi.dll` dan `d3d11.dll`.

### 4.4 Penuntasan Simbol DXVK & Duplikat Impor (`Wave 2A`)
- **Duplikat impor:** `SymbolRegistry::audit_imports` dan patching IAT di `module_loader.rs` memproses tiap slot `iat_slot_rva` secara independen sehingga simbol yang muncul berulang (seperti `_fileno` di `dxgi.dll` dan `d3d11.dll`) semuanya tertambal dengan benar. Audit laporan menambahkan metrik unik vs total bila perlu agar tidak membingungkan.
- **Full `CONTEXT` (`1232` byte) & `RtlUnwindEx` (Keputusan 1A):** ditempatkan pada `windows-runtime` (`#[repr(C, align(16))]` fixed-width + `const` `size_of == 1232` & `offset_of!` asserts untuk `ContextFlags`, `Rsp`, `Rbp`, `Rip`, `Xmm0..Xmm15`) menggantikan `X64ContextSubset` (144B) di seluruh batas `extern "win64"` (`RtlCaptureContext`, `RtlVirtualUnwind`, `RtlUnwindEx`, `RaiseException`, dan `seh_unwind_test.c`) agar nol risiko pencampuran layout memori. `RtlUnwindEx` mendukung unwinding frame berantai dan non-local transfer ke `TargetIp` dengan `ReturnValue` di `rax`; dispatch 2-fase `EHANDLER`/`UHANDLER` (`__C_specific_handler`) ditunda sampai Wave 2C benar-benar menemui *throw* C++ dari DXVK.
- **`msvcrt.dll` subset DXVK:** tetap `#![no_std]` murni (`MmapAllocator`, buffer file CRT dari M1, helper formatting angka/string ringkas). Untuk fungsi locale/timezone yang tidak dipakai DX11 rendering (mis. `setlocale`, `localeconv`), kembalikan perilaku locale `"C"` yang sah sesuai standar CRT Windows.
- **`ADVAPI32.dll`, `SETUPAPI.dll`, `VERSION.dll`:** didaftarkan sebagai modul builtin via `BuiltinModuleRegistry` hanya dengan simbol yang benar-benar diimpor `dxgi.dll`/`d3d11.dll` (nol `dead_code`). Registry (`RegOpenKeyExA`/`RegQueryValueExA/W`/`RegCloseKey`/`RegNotifyChangeKeyValue`) memakai tabel kunci konfigurasi minimal *in-memory* (mendukung `ERROR_FILE_NOT_FOUND` bersih untuk key yang belum ada).

### 4.5 Windowing Wayland-Only (`crates/wayland-runner`) (`Wave 2B`)
- Memuat **`libwayland-client.so.0`** secara dinamis (`dlopen`/`dlsym`) di dalam `crates/wayland-runner` untuk menjamin struct `wl_display*` dan `wl_surface*` adalah objek asli dari `libwayland-client`.
- **Keputusan 2A:** Menggunakan binding tipis `dlopen("libwayland-client.so.0")` + tabel `wl_interface` statis minimal untuk `wl_display`, `wl_registry`, `wl_compositor`, `wl_surface`, `wl_seat`, `wl_pointer`, `wl_keyboard`, `wl_output`, `xdg_wm_base`, `xdg_surface`, dan `xdg_toplevel` (tanpa dependensi crate `wayland-client`/`wayland-protocols`, tanpa `build.rs`, dan tanpa `X11`). Signature pesan dan pemanggilan `wl_proxy_marshal_flags` wajib dicocokkan dengan berkas XML `wayland`/`wayland-protocols` yang terpasang di mesin. Protokol *relative pointer* / *pointer constraints* diaktifkan di **Wave 3C**.
- Peta `HWND` → `WaylandWindow { wl_display, wl_surface, xdg_surface, xdg_toplevel, width, height, title, style, visible, window_proc, extra_bytes }`.
- **Keputusan 3A:** Menyediakan `USER32.dll` (25 simbol DXVK) + `wl_display` roundtrip/configure internal di `CreateWindowExW` dan `vkQueuePresentKHR` (tanpa `PeekMessageW`/`GetMessageW`/`DispatchMessageW`/`ShowWindow` di M2) serta `GDI32.dll` (21 simbol DXVK, termasuk `D3DKMT*` dengan return status aman agar DXVK tetap memilih adapter Vulkan).

### 4.6 Jembatan `vulkan-1.dll` (`crates/wayland-runner`) (`Wave 2C`)
- Didaftarkan ke `ModuleLoader::builtins_mut()` sebagai `"vulkan-1.dll"` sebelum memuat `dxgi.dll`/`d3d11.dll`.
- Memuat `libvulkan.so.1` via `dlopen` di awal `win64-wayland-runner`.
- Resolusi `vkGetInstanceProcAddr` / `vkGetDeviceProcAddr` mengembalikan thunk **`extern "win64"`** yang meneruskan panggilan ke pointer fungsi SysV AMD64 dari `libvulkan.so.1`!
  - **Kritis ABI:** fungsi `extern "win64"` (Microsoft x64 ABI: `rcx, rdx, r8, r9`, 32-byte home space) **TIDAK** kompatibel langsung dengan fungsi C Linux SysV (`rdi, rsi, rdx, rcx, r8, r9`). Oleh karena itu setiap fungsi Vulkan yang terekspos ke `dxgi.dll`/`d3d11.dll` wajib melewati **adapter trampoline `extern "win64"` → `extern "C"`** (bukan meneruskan pointer fungsi `libvulkan.so.1` mentah!).
  - Untuk M2 (`Wave 2C`), adapter dibangun terstruktur untuk seluruh fungsi Vulkan instance/device yang dipanggil DXVK (dengan *symbol audit/log* otomatis bila DXVK meminta nama `vk*` yang belum terdaftar agar tidak pernah terjadi loncatan ABI salah!).
- Translasi ekstensi & surface:
  - Pada `vkEnumerateInstanceExtensionProperties`: laporkan `VK_KHR_win32_surface` jika host mendukung `VK_KHR_wayland_surface`.
  - Pada `vkCreateInstance`: ganti nama ekstensi `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` di salinan array `ppEnabledExtensionNames`.
  - Pada `vkCreateWin32SurfaceKHR(instance, pCreateInfoWin32, pAllocator, pSurface)`: lookup `HWND` → `(wl_display*, wl_surface*)` asli, susun `VkWaylandSurfaceCreateInfoKHR`, lalu panggil `vkCreateWaylandSurfaceKHR`.
  - Pada `vkGetPhysicalDeviceWin32PresentationSupportKHR`: teruskan ke `vkGetPhysicalDeviceWaylandPresentationSupportKHR(physicalDevice, queueFamilyIndex, wl_display)`.
- **Pemuatan bersama `dxgi.dll` + `d3d11.dll`:** pastikan `ModuleLoader` menemukan keduanya dari `--prefix` / `system32` secara case-insensitive sehingga impor statis `d3d11.dll → dxgi.dll!CreateDXGIFactory1` langsung tertaut tanpa perlu stub.

---

## 5. Rencana Wave & Verifikasi M2

| Wave | Fokus | Kriteria Lulus |
|---|---|---|
| **Wave 2A** | Crash backtrace simbolik (`rt_sigaction`), `--trace-module`, migrasi **`CONTEXT` 1232B + `RtlUnwindEx` frame-only** (1A), **91 simbol unik baru** (`KERNEL32` 21 + `msvcrt` 57 termasuk duplikat `_fileno` + `ADVAPI32` 6 + `SETUPAPI` 4 + `VERSION` 3 → total **195 simbol**) | `win64-runner inspect` pada `dxgi.dll` → **`161 ready, 38 missing`** (sisa `USER32` 25 + `GDI32` 13) dan `d3d11.dll` → **`157 ready, 43 missing`** (sisa `USER32` 21 + `GDI32` 21 + `dxgi` 1); unit test & Miri lulus; test crash handler & `--trace-module` lulus. |
| **Wave 2B** | Trait `ThreadSpawner` di `linux-host`, crate baru `crates/wayland-runner`, integrasi `libwayland-client.so.0` asli (`wl_surface`/`xdg_toplevel`/`wl_seat`/antarmuka pointer lock), `USER32.dll` (25) & `GDI32.dll` (21) | `win64-wayland-runner inspect` pada `dxgi.dll` & `d3d11.dll` melaporkan **`0 missing` total** (selain `dxgi.dll!CreateDXGIFactory1` saat di-inspect terpisah, yang terselesaikan saat load bersama); test thread `PosixThreadSpawner` aman glibc TLS + `GS` TEB; test buka-tutup window Wayland asli. |
| **Wave 2C** | Builtin `vulkan-1.dll` (`extern "win64"` → `extern "C"` adapter + translasi `VK_KHR_win32_surface` → `VK_KHR_wayland_surface`), load bersama `dxgi.dll` + `d3d11.dll` DXVK asli, fixture `dx11_triangle_test.exe` | **Frame segitiga DX11 pertama tampil di desktop Wayland** menggunakan `d3d11.dll` + `dxgi.dll` DXVK asli (log `Present` sukses & nol crash/segfault; screenshot verifikasi visual opsional). |

### Jembatan Langsung ke Milestone 3 (`StarRail.exe` — Ringkasan Peta Jalan)
Spec M3 akan ditulis terpisah setelah M2 lulus. Kontrak yang sudah dikunci untuk M3:
- **Wave 3A:** audit penuh `GameAssembly.dll` + `mhypbase.dll`, prefix tipis (`drive_c/`, mapping drive DOS non-`Z:`, sync folder `Fonts/`, path shader cache DXVK), `CreateProcessW` + emulasi parent `steam.exe` (opt-in generik tanpa IPC Steam client).
- **Wave 3B:** `ws2_32.dll` + HTTPS/TLS memakai CA sistem Linux, `crypt32.dll`/`wintrust.dll` + 2 flag opt-in generik (`BLOCK_FIRST_REQ=1`, `STUB_WINTRUST=1`), serta `ole32`/`winmm`/sisa `kernel32` & `user32` yang benar-benar dipanggil HSR.
- **Wave 3C:** XInput via `evdev`/`hidraw` (tanpa DirectInput), audio **PipeWire** (`libpipewire-0.3.so.0`), aktivasi relative mouse/pointer lock Wayland untuk kamera 3D, dan uji boot + login `StarRail.exe`.

---

## 6. Catatan untuk Diserahkan ke Implementer / Keputusan Kecil
- **Urutan adapter trampoline Vulkan (`extern "win64"` → `extern "C"`):** daftar fungsi Vulkan Wave 2C dikumpulkan langsung dari panggilan aktual `dxgi.dll`/`d3d11.dll` DXVK saat menjalankan `dx11_triangle_test.exe` (bisa diekstrak dari wrapper `vulkan-1` XML/list atau tabel ringkas generik bertipe fixed-width).
- **Detail `D3DKMT*` di `GDI32.dll`:** dimulai dari return nilai status aman yang membuat DXVK tetap memilih adapter Vulkan.
- **Detail `setlocale`/`localeconv`/`strftime` di `msvcrt.dll`:** implementasi locale `"C"` standar murni `#![no_std]`.
