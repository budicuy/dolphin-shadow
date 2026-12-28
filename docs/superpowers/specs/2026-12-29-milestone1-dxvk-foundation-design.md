# Dolphin-Shadow — Spesifikasi Desain Milestone 1: Fondasi Runtime Menuju DXVK (DX11)

> **Status:** Siap Disetujui (Builder Check selesai & seluruh keputusan sudah dimasukkan)
> **Lokasi Workspace:** `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (terisolasi penuh dari `dolphin-proton`)
> **Baseline:** Commit `c3df48c` (`main`, Milestone 0 selesai: 54/54 test, 28/28 Miri, Clippy `-D warnings` bersih, `win64-runner` 108 KB statis `#![no_std]`)
> **Tanggal:** 2026-12-29
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

---

## 1. Tujuan & Arah Arsitektur

Milestone 1 (**M1**) membangun fondasi runtime pure Rust `#![no_std]` paling ramping dan tepat sasaran untuk menuju **integrasi DXVK (DX11)** pada Milestone 2 (**M2**) dengan pendekatan *game-driven* — hanya membangun kemampuan yang benar-benar diperlukan oleh DXVK Windows serta aplikasi Windows ber-CRT nyata, tanpa menambah stub kosong maupun melanggar aturan `dead_code = "deny"`.

Hasil inspeksi langsung memakai `win64-runner inspect` (Milestone 0) terhadap **DXVK `dxgi.dll` (5.1 MB)** dan **`d3d11.dll` (7.0 MB)** asli di mesin pengembangan menunjukkan kebutuhan nyata berikut:
- **`dxgi.dll`:** 199 impor (`11 ready, 188 missing`) — `KERNEL32.dll` (73), `msvcrt.dll` (75), `USER32.dll` (25), `GDI32.dll` (13), `ADVAPI32.dll` (6), `SETUPAPI.dll` (4), `VERSION.dll` (3).
- **`d3d11.dll`:** 200 impor (`12 ready, 188 missing`) — `KERNEL32.dll` (76), `msvcrt.dll` (72), `USER32.dll` (21), `GDI32.dll` (21), `ADVAPI32.dll` (5), `SETUPAPI.dll` (4), `dxgi.dll` (1).
- Keduanya memuat direktori PE32+: **`EXPORT`**, **`IMPORT`**, **`RESOURCE`**, **`EXCEPTION` (`.pdata`, 90–130 KB)**, **`BASERELOC`**, dan **`TLS` (40 byte `IMAGE_TLS_DIRECTORY64`)**.
- **`vulkan-1.dll`** dimuat DXVK secara dinamis melalui `LoadLibraryA` + `GetProcAddress`, bukan diimpor statis.

### Keputusan Arsitektur yang Sudah Dikunci User
1. **Jalur A untuk DXVK (M2):** Memuat **DLL Windows DXVK asli** (`d3d11.dll`, `dxgi.dll`) + shim **`vulkan-1.dll`** (`VK_KHR_win32_surface` / `HWND` → `VK_KHR_wayland_surface` / `wl_surface`). Ditolak: Jalur B (`dxvk-native` + ratusan metode COM vtable `d3d11`/`dxgi` Win64 yang harus diulang lagi untuk DX12 `vkd3d-proton`).
2. **Core runtime tetap 100% pure Rust `#![no_std]`**, bebas `std` maupun `libc`, **NTSync-only** (`/dev/ntsync`, tanpa Fsync/Esync), dan **Wayland-only** untuk target grafis M2 (tanpa X11).
3. **Hook modul virtual/builtin host di Multi-DLL Loader M1:** `LoadLibraryA/W` dan `GetModuleHandleA/ExA/W` harus mendukung registrasi modul virtual/builtin dari host sebelum mencari berkas `.dll` di disk, sehingga M2 cukup mendaftarkan `vulkan-1.dll` tanpa merombak loader.
4. **Arsitektur jembatan `libvulkan.so.1` ditunda sebagai keputusan M2** (tidak dikunci di M1): M2 akan membandingkan secara objektif:
   - **(a)** proses/sidecar terpisah dengan *shared-memory ring buffer* (menghindari latensi IPC per-call), vs
   - **(b)** binary runner grafis terpisah yang boleh memanggil `libvulkan.so.1` *in-process*,
   sementara 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap murni `#![no_std]` tanpa `libc` dan lulus Miri.
5. **Target bukti konkret M1 (Opsi 1B):** 4 suite fixture PE64 freestanding di `fixtures/windows-m1/` **ditambah** dukungan inspeksi & pengujian manual terhadap binary Windows eksternal nyata (mis. `7z.exe` yang disediakan manual secara lokal — tidak di-commit ke git dan tidak mewajibkan akses internet saat `cargo test`).
6. **Pecahan Wave *(usulan yang dapat dikoreksi saat review spec)*:** Satu spesifikasi M1 utuh dengan **3 implementation plan terpisah** (`Wave 1A` → `Wave 1B` → `Wave 1C`) agar setiap wave ramping, mudah di-debug, dan cepat diuji.

---

## 2. Target (Goals), Di Luar Lingkup (Non-Goals), dan Anti-Goals

### Target Milestone 1 (Goals)
1. **Multi-DLL Loader, Export/Forwarder & Hook Modul Builtin Host (`Wave 1A`):**
   - Parser PE32+ **Export Directory** (ekspor nama, ordinal, dan forwarder string `dll.symbol` / `dll.#ordinal`), **TLS Directory** (`IMAGE_TLS_DIRECTORY64`), dan **Exception Directory** (`.pdata` `RUNTIME_FUNCTION`).
   - `ModuleTable` + `BuiltinModuleRegistry` (mendukung resolusi modul virtual/builtin host lebih dulu sebelum pencarian berkas `.dll` di disk secara case-insensitive).
   - Siklus hidup modul penuh: `DllMain(DLL_PROCESS_ATTACH)` berurutan dependensi, `DLL_PROCESS_DETACH` terbalik saat exit/unload, `LoadLibraryA/W`, `FreeLibrary`, `GetModuleHandleA/ExA/W`, `GetProcAddress` (nama, ordinal, dan forwarder berantai), `GetModuleFileNameW`.
2. **PE Static TLS & FLS (`Wave 1A`):**
   - Alokasi array pointer blok `.tls` per thread pada `gs:[0x58]` (`ThreadLocalStoragePointer`) dengan kapasitas pre-sized `MAX_STATIC_TLS_SLOTS = 64` per thread, penyalinan data template `.tls` (termasuk zero-fill tail) untuk setiap modul yang memiliki `IMAGE_DIRECTORY_ENTRY_TLS`, serta pemanggilan TLS callback (`DLL_PROCESS_ATTACH` / `DLL_THREAD_ATTACH` / `DLL_THREAD_DETACH`). *(Keputusan M1: pengisian blok retroaktif ke worker thread yang sudah terlanjur hidup ketika DLL ber-`.tls` baru di-`LoadLibrary` ditunda ke M2; DXVK dimuat sebelum worker rendering aktif.)*
   - API Fiber-Local Storage: `FlsAlloc` (dengan callback destructor), `FlsGetValue`, `FlsSetValue`, `FlsFree`.
3. **Waktu, ANSI, Filesystem Minimal & Subset `msvcrt.dll` (`Wave 1A`):**
   - Waktu: `QueryPerformanceCounter`, `QueryPerformanceFrequency`, `Sleep`, `GetTickCount64`.
   - Konversi ANSI / env: `GetEnvironmentVariableW`, `MultiByteToWideChar` (UTF-8 / ASCII).
   - Translasi path Windows (`C:\...` / `C:/...` → **flat** `<prefix>/...` secara case-insensitive; default `--prefix` = **direktori berkas `.exe` yang dijalankan**; drive selain `C:` mengembalikan `ERROR_PATH_NOT_FOUND` di M1) yang diuji penuh di Miri.
   - Filesystem minimal: `CreateFileA/W`, `ReadFile`, `WriteFile` (mendukung handle file nyata selain konsol), `SetFilePointerEx`, `GetFileSizeEx`, `CreateDirectoryW`, `FlushFileBuffers`.
   - Subset `msvcrt.dll` pure Rust yang benar-benar diuji oleh fixture M1 (contoh inti: `calloc`, `malloc`, `free`, `realloc`, `_aligned_malloc`, `_aligned_free`, `fopen`, `_wfopen`, `fclose`, `fread`, `fwrite`, `fflush`, `_fstat64`, `_initterm`, `_lock`/`_unlock`, `abort`, `_errno`, `_wcsicmp`).
4. **Multi-Threading Nyata, NTSync Lengkap & Virtual Memory Penuh (`Wave 1B`):**
   - Thread nyata: `CreateThread` (raw Linux `clone` dengan stack privat + `TEB`/`GS` terpisah + alokasi Static TLS per thread + `THREAD_ATTACH` ke semua modul aktif + `THREAD_DETACH` saat keluar), `ExitThread`, `GetExitCodeThread`, `GetThreadId`, `GetCurrentThread`, `GetCurrentProcess`, `DuplicateHandle`.
   - NTSync kernel Linux (`/dev/ntsync`): `CreateMutexW`/`ReleaseMutex`, `CreateSemaphoreA/W`/`ReleaseSemaphore`, `WaitForMultipleObjects` (`WAIT_ANY` & `WAIT_ALL`, `NTSYNC_IOC_CREATE_MUTEX`, `NTSYNC_IOC_MUTEX_UNLOCK`, `NTSYNC_IOC_CREATE_SEM`, `NTSYNC_IOC_SEM_RELEASE`, `NTSYNC_IOC_WAIT_ALL`).
   - Sinkronisasi user-space Linux (`futex` murni `#![no_std]`): `CriticalSection` (`Initialize`/`Enter`/`Leave`/`Delete`), `SRWLock` (`Initialize`/`Acquire`/`Release` Exclusive & Shared), dan `ConditionVariable` (`Initialize`/`SleepConditionVariableSRW`/`WakeConditionVariable`/`WakeAllConditionVariable`).
   - Virtual memory nyata: `VirtualMemoryTracker` (Miri-pure di `windows-runtime`) mendukung `MEM_RESERVE`, `MEM_COMMIT`, `MEM_DECOMMIT`, `MEM_RELEASE`, `VirtualProtect`, dan `VirtualQuery` (`MEMORY_BASIC_INFORMATION`).
5. **SEH / Unwind x64 Ramping & Audit DXVK (`Wave 1C` — Opsi 1A):**
   - `RtlLookupFunctionEntry` (binary search `.pdata` `RUNTIME_FUNCTION` per modul terpetakan).
   - `RtlVirtualUnwind` minimal (menangani `UNWIND_INFO` prolog standar x64 buatan `clang`/MSVC/MinGW: `PUSH_NONVOL`, `ALLOC_LARGE`, `ALLOC_SMALL`, `SET_FPREG`, `SAVE_NONVOL`).
   - `RtlCaptureContext`, `AddVectoredExceptionHandler` / `RemoveVectoredExceptionHandler`, dan software `RaiseException` yang memanggil Vectored Exception Handler (VEH) terdaftar.
   - *(Ditunda ke M2/sesuai kebutuhan DXVK nyata: `__C_specific_handler` + `SCOPE_TABLE`, `RtlUnwindEx`, `RtlRestoreContext`, struct `CONTEXT` 1232 byte penuh, serta konversi hardware fault `SIGSEGV`/`SIGFPE`/`SIGILL` via `sigaltstack` + `ucontext_t`.)*
   - Audit `win64-runner inspect` terukur pada `d3d11.dll`/`dxgi.dll` DXVK asli untuk menghasilkan daftar simbol sisa M2.
6. **Bukti Konkret M1 (Opsi 1B + 2A):**
   - 4 suite fixture PE64 freestanding di `fixtures/windows-m1/` (seluruhnya dibangun di Linux tanpa dependensi Windows/Wine).
   - Dukungan opsi `--prefix <dir>` pada `win64-runner run` dan hook opsional `EXTERNAL_WINDOWS_PE_PATH` (mis. `7z.exe` lokal yang tidak di-commit ke repo) dengan kriteria lulus: `inspect` wajib sukses mem-parse penuh header/impor/ekspor/TLS/`.pdata` tanpa crash, dan `run` wajib mengeksekusi sejauh simbol M1 tersedia lalu menangkap simbol di luar M1 secara rapi dengan `[MISSING] ...` exit `127` (nol segfault).

### Di Luar Lingkup Milestone 1 (Non-Goals — Ditunda ke M2/M3)
- `USER32.dll`, `GDI32.dll` (`D3DKMT*`), `ADVAPI32.dll`, `SETUPAPI.dll`, `VERSION.dll` (M2).
- Windowing & presentasi **Wayland**, `HWND` → `wl_surface`, dan jembatan **`libvulkan.so.1` / `vulkan-1.dll`** (M2).
- Rendering DXVK (`d3d11.dll`/`dxgi.dll`) dan `vkd3d-proton` (`d3d12.dll`) (M2/M3).
- Fallback Fsync/Esync atau dukungan X11 (dikecualikan selamanya).
- Multi-process `CreateProcess`, Winsock/TLS jaringan, WebView/Chromium, anticheat, WoW64 32-bit.
- Memuat `.dll` Wine atau memakai `server_protocol.h` Wine.
- Meng-commit binary Windows eksternal berhak cipta (`7z.exe`, dll.) ke dalam repositori.

### Anti-Goals
- Melanggar `AGENTS.md`: ada identifier/output mengandung `dolphin`/`shadow` (selain root folder & header copyright), ada `#[allow(...)]`, ada `dead_code`, ada `.unwrap()`/`.expect()`, ada cast `as` pemotong bit di parsing PE/ABI, ada `usize`/`isize` pada struct biner/`extern "win64"`, atau ada blok `unsafe` tanpa `// SAFETY:`.
- Menautkan `std` atau `libc` ke 4 crate inti.
- Menambahkan stub kosong `USER32`/`GDI32`/`vulkan-1.dll` di M1.
- Menyentuh repositori saudara `dolphin-proton`.

---

## 3. Batasan Teknis & Hasil Recon Terverifikasi

- **Nomor `ioctl` `/dev/ntsync` terverifikasi langsung dari `/usr/include/linux/ntsync.h` pada kernel ini:**
  - `NTSYNC_IOC_CREATE_SEM = 0x4008_4E80` (`struct ntsync_sem_args { count: u32, max: u32 }`, 8 byte)
  - `NTSYNC_IOC_SEM_RELEASE = 0xC004_4E81` (`u32`)
  - `NTSYNC_IOC_CREATE_MUTEX = 0x4008_4E84` (`struct ntsync_mutex_args { owner: u32, count: u32 }`, 8 byte)
  - `NTSYNC_IOC_MUTEX_UNLOCK = 0xC008_4E85` (`struct ntsync_mutex_args`, 8 byte)
  - `NTSYNC_IOC_WAIT_ANY = 0xC028_4E82` (`struct ntsync_wait_args`, 40 byte, **`owner != 0` wajib**)
  - `NTSYNC_IOC_WAIT_ALL = 0xC028_4E83` (`struct ntsync_wait_args`, 40 byte, **`owner != 0` wajib**)
- **Raw Syscall Linux x86-64 baru yang diperlukan M1:** `clone`, `futex`, `nanosleep`, `lseek`, `mkdirat`, `ftruncate`, `getdents64`, `exit` (khusus keluar satu thread, berbeda dari `exit_group`). *(Keputusan 1A: `rt_sigaction`/`rt_sigreturn`/`sigaltstack` ditunda ke M2 bila DXVK memerlukan penangkapan hardware fault.)*
- **Disiplin Miri:** Seluruh logika baru yang bebas syscall (`export.rs`, `tls.rs`, `exception.rs`, `path.rs`, `module_table.rs`, `virtual_memory.rs`, `unwind.rs`, `msvcrt` logic helpers) ditempatkan di `portable-executable` dan `windows-runtime` sehingga tetap 100% lulus `cargo +nightly miri test`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]` baru (`ModuleHandle(u64)`, `ThreadId(u32)`, `ProcessId(u32)`), enum pengganti parameter `bool` berderet (`ModuleLoadReason`, `WaitMode`, `FileAccessMode`, `FileCreationDisposition`, `LockMode`, `MemoryProtection`), dan compile-time `size_of`/`offset_of!` assertion untuk setiap struct `#[repr(C)]` baru (`ImageTlsDirectory64`, `RuntimeFunction`, `UnwindInfoHeader`, `MemoryBasicInformation`, `CriticalSectionLayout`, `NtSyncSemArgs`, `NtSyncMutexArgs`).
- **Keterbatasan `7z.exe` (Opsi 1B):** `7z.exe` tidak tersedia di repo dan tidak diunduh saat `cargo test`. Test otomatis M1 menguji 4 fixture reproducible di `fixtures/windows-m1/` serta mendukung variabel lingkungan opsional `EXTERNAL_WINDOWS_PE_PATH` untuk menguji `inspect`/eksekusi binary eksternal seperti `7z.exe` secara manual tanpa membuat CI/test lokal gagal bila file tidak ada.

---

## 4. Arsitektur & Penambahan per Crate (Wave 1A → 1B → 1C)

### 4.1 `portable-executable` (Miri-pure, `#![no_std]`)
- `types.rs`: tambah `EXPORT_DIRECTORY_INDEX = 0`, `EXCEPTION_DIRECTORY_INDEX = 3`, `TLS_DIRECTORY_INDEX = 9`.
- `export.rs` *(Wave 1A)*:
  - Mem-parse `IMAGE_EXPORT_DIRECTORY` (`40` byte fixed-width + `const` assertion).
  - Menghasilkan `ExportTable<'a>` berisi `dll_name`, `ordinal_base: u32`, daftar `ExportedSymbol<'a>` (`ordinal`, `name: Option<&'a str>`, `target: ExportTarget` = `Rva(RelativeVirtualAddress)` | `Forwarder(&'a str)`).
  - Deteksi forwarder: bila `function_rva` jatuh di dalam rentang `[export_dir_start, export_dir_end)`, baca C-string null-terminated di lokasi tersebut.
- `tls.rs` *(Wave 1A)*:
  - Mem-parse `IMAGE_TLS_DIRECTORY64` (`40` byte fixed-width + `const` assertion): `start_address_of_raw_data: VirtualAddress`, `end_address_of_raw_data: VirtualAddress`, `address_of_index: VirtualAddress`, `address_of_callbacks: VirtualAddress`, `size_of_zero_fill: u32`, `characteristics: u32`.
- `exception.rs` *(Wave 1C)*:
  - Mem-parse `.pdata` menjadi irisan `RuntimeFunction` (`#[repr(C)]`, `12` byte fixed-width: `begin_address`, `end_address`, `unwind_data` bertipe `RelativeVirtualAddress`) dan helper binary search `find_runtime_function(functions, rva)`.

### 4.2 `windows-runtime` (Miri-pure, `#![no_std]`)
- `nt_types.rs`: tambah `ModuleHandle(u64)`, `ThreadId(u32)`, `ProcessId(u32)`, dan `WaitMode` (`Any`, `All`), `MemoryState` (`Free`, `Reserve`, `Commit`), `MemoryProtection` (enum/bitmask typed).
- `module_table.rs` *(Wave 1A)*:
  - `ModuleEntry`: `handle: ModuleHandle`, `canonical_name: SmallVec<[u8; 64]>`, `full_path_utf16: SmallVec<[u16; 128]>`, `image_size: u32`, `ref_count: u32`, `tls_slot_index: Option<u32>`, `origin: ModuleOrigin` (`BuiltinHost` | `MappedImage`), `state: ModuleInitState` (`Loading`, `Attached`, `Detached`).
  - Lookup case-insensitive by name atau by address (`contains_address(VirtualAddress)` untuk `GetModuleHandleExA/W` flag `FROM_ADDRESS`).
  - **`BuiltinModuleRegistry`:** daftar statis/terdaftar modul virtual milik host (memetakan `(canonical_dll_name, symbol_lookup)` → `VirtualAddress`). Pada binary release `win64-runner` hanya diisi `kernel32.dll`, `msvcrt.dll`, dan forwarding `api-ms-win-core-*` (bersih tanpa DLL uji dummy). Registrasi modul virtual uji `host_virtual_probe.dll` diuji langsung di unit/integration test `linux-host` untuk membuktikan `LoadLibraryA` + `GetProcAddress` bekerja mulus tanpa file di disk (jalur yang sama yang akan dipakai `vulkan-1.dll` di M2).
- `path.rs` *(Wave 1A)*:
  - Translasi path Windows (`C:\Dir\File.dll`, `C:/Dir/File.dll`, `\\?\C:\...`, path relatif) menjadi komponen relatif di bawah prefix Linux, dengan normalisasi separator dan penolakan path traversal (`..` yang keluar dari root prefix).
- `ntsync.rs` *(Wave 1B)*:
  - Perluas trait `NtSyncBackend` dengan `create_semaphore(initial_count, max_count)`, `release_semaphore(id, release_count)`, `create_mutex(initial_owner_tid)`, `release_mutex(id, owner_tid)`, `wait_multiple(ids, wait_mode, timeout_ms)`.
  - Perluas `MockNtSyncBackend` untuk menguji seluruh semantik Mutex (rekursif per owner!), Semaphore (batas `max_count`), dan `WaitAll`/`WaitAny` di bawah Miri.
- `handle_table.rs` *(Wave 1A/1B)*:
  - Perluas `HandleEntry` dengan varian `File(FileDescriptorRaw)`, `NtSyncMutex(NtSyncObjectId)`, `NtSyncSemaphore(NtSyncObjectId)`, dan `Thread(ThreadObjectId)`.
- `virtual_memory.rs` *(Wave 1B)*:
  - `VirtualMemoryTracker` berbasis `SmallVec<[RegionEntry; 32]>` melacak status setiap region (`Free`, `Reserve`, `Commit`), basis alokasi, ukuran, dan proteksi Win32 untuk `MEM_RESERVE`, `MEM_COMMIT`, `MEM_DECOMMIT`, `MEM_RELEASE`, `VirtualProtect`, dan `VirtualQuery` (`MEMORY_BASIC_INFORMATION` `#[repr(C)]`, 48 byte, dengan `const` size assertion).
- `unwind.rs` *(Wave 1C)*:
  - Parser `UNWIND_INFO` (`4` byte header + array `UNWIND_CODE` 2-byte) dan evaluator stack unwind x64 murni (`unwind_frame`) yang dapat diuji penuh di bawah Miri menggunakan snapshot frame & `.pdata` sintetis.
- `symbol_registry.rs` *(Wave 1A–1C)*:
  - Diperluas bertahap per wave hanya dengan simbol yang benar-benar diuji oleh fixture wave tersebut (nol `dead_code`), mencakup `kernel32.dll` (termasuk varian ANSI `A` yang teridentifikasi dari DXVK) dan `msvcrt.dll` subset minimal (beserta forwarding `api-ms-win-core-*` / `api-ms-win-crt-*` bila diperlukan fixture).

### 4.3 `linux-host` (`#![no_std]`, nol `libc`)
- `syscall.rs`: tambah `sys_lseek`, `sys_mkdirat`, `sys_ftruncate`, `sys_nanosleep`, `sys_futex_wait`/`sys_futex_wake`, `sys_clone_thread`, `sys_exit_thread`, `sys_rt_sigaction`.
- `ntsync_device.rs` *(Wave 1B)*: implementasi penuh `NtSyncBackend` untuk Semaphore, Mutex (dengan `owner: sys_gettid()`), `WAIT_ANY`, dan `WAIT_ALL` langsung di `/dev/ntsync`.
- `sync_primitives.rs` *(Wave 1B)*: `CriticalSection`, `SRWLock` (exclusive/shared dengan atomic state 64-bit + `futex`), dan `ConditionVariable` (`SleepConditionVariableSRW` / `Wake` / `WakeAll` dengan atomic sequence counter + `futex`).
- `thread_manager.rs` *(Wave 1B)*: manajemen stack `mmap` (dengan guard page `PROT_NONE` di batas bawah!), alokasi `TEB`/`PEB` + array `gs:[0x58]` Static TLS per thread, pemanggilan `clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)`, tracking thread handle untuk `WaitForSingleObject`/`GetExitCodeThread`, dan pembersihan TLS/FLS/GS saat `ExitThread`.
- `filesystem.rs` *(Wave 1A)*: resolver direktori **case-insensitive** per segmen path di Linux (`getdents64` atau `openat` fallback) agar `C:\Windows\System32\PLUGIN.DLL` menemukan `plugin.dll` pada filesystem Linux case-sensitive.
- `module_loader.rs` *(Wave 1A)*: loader multi-DLL rekursif (resolusi dependensi BFS/DFS dengan deteksi siklus), penulisan slot `address_of_index` Static TLS, pemanggilan TLS callback + `DllMain`, resolusi `GetProcAddress` (nama, ordinal, forwarder berantai), dan `BuiltinModuleRegistry`.
- `seh_host.rs` *(Wave 1C — Opsi 1A)*: registrasi tabel `.pdata` per modul yang terpetakan, `RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `RtlCaptureContext`, `AddVectoredExceptionHandler` / `RemoveVectoredExceptionHandler`, dan software `RaiseException` (tanpa `__C_specific_handler` / `rt_sigaction` di M1).
- `win64_api.rs` & `msvcrt_api.rs`: handler `extern "win64"` fixed-width dengan `// SAFETY:` lengkap dan dukungan `--trace-symbols` untuk kedua DLL (`kernel32.dll` dan `msvcrt.dll`).

### 4.4 `executable-runner` (`win64-runner`)
- Opsi CLI baru: `win64-runner run [--trace-symbols] [--prefix <dir>] <path.exe>` (default prefix = direktori berkas `.exe` yang dijalankan).
- Tetap ELF 64-bit statis murni (`-static -nostartfiles -nostdlib`), bebas `libc`/`libstd`.

---

## 5. Strategi Fixture & Pengujian (Opsi 1B)

Seluruh fixture otomatis di `fixtures/windows-m1/` dibangun reproducible di Linux via `llvm-dlltool` + `clang --target=x86_64-pc-windows-msvc` + `lld-link`:
1. **Wave 1A:**
   - `plugin_core.dll` + `plugin_forwarder.dll` + `module_loader_test.exe`: memverifikasi `DllMain` (`DLL_PROCESS_ATTACH`/`DETACH`), impor lintas-DLL, `Export` nama & ordinal, forwarder `plugin_forwarder.dll!ForwardedAdd -> plugin_core.dll.AddNumbers`, `LoadLibraryA/W`, `GetModuleHandleA/ExA/W` (termasuk `FROM_ADDRESS`), `GetProcAddress`, dan `GetModuleFileNameW`. *(Resolusi modul builtin/virtual `host_virtual_probe.dll` diuji di unit/integration test `linux-host` agar binary release `win64-runner` tetap bersih.)*
   - `crt_fs_tls_test.exe`: memverifikasi PE Static TLS (`.tls` + `gs:[0x58]` + callback), `FlsAlloc`/`FlsSetValue`/`FlsGetValue`/`FlsFree` (termasuk destructor), `QueryPerformanceCounter`/`Frequency`, `Sleep`, `GetTickCount64`, `GetEnvironmentVariableW`, `MultiByteToWideChar`, translasi path `C:\...` case-insensitive (`CreateDirectoryW`, `CreateFileA/W`, `WriteFile`, `SetFilePointerEx`, `GetFileSizeEx`, `ReadFile`), dan subset `msvcrt.dll` (`calloc`, `malloc`, `realloc`, `free`, `_aligned_malloc`/`_aligned_free`, `fopen`/`_wfopen`, `fwrite`/`fread`/`fflush`/`fclose`, `_fstat64`, `_initterm`, `_lock`/`_unlock`, `_wcsicmp`, `_errno`).
2. **Wave 1B:**
   - `threads_sync_vm_test.exe`: memverifikasi `CreateThread` paralel (multi-thread nyata dengan `TEB`/`GS` & Static TLS terpisah per thread), `CreateMutexW`/`ReleaseMutex`, `CreateSemaphoreA/W`/`ReleaseSemaphore`, `WaitForMultipleObjects` (`WAIT_ANY` & `WAIT_ALL`), `CriticalSection`, `SRWLock` + `ConditionVariable` (producer-consumer nyata!), dan `MEM_RESERVE` → `MEM_COMMIT` → `VirtualProtect` → `VirtualQuery` → `MEM_DECOMMIT` → `MEM_RELEASE`.
3. **Wave 1C:**
   - `seh_unwind_test.exe`: memverifikasi `.pdata` nyata buatan `clang`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind` melalui frame bersarang, `RtlCaptureContext`, serta software `RaiseException` yang ditangkap Vectored Exception Handler (`AddVectoredExceptionHandler` / `RemoveVectoredExceptionHandler`).
   - Tes audit `inspect` read-only terhadap `d3d11.dll`/`dxgi.dll` DXVK asli (dijalankan otomatis bila file tersedia, mencetak ringkasan progres `ready/missing` menuju M2).
   - Hook verifikasi opsional `EXTERNAL_WINDOWS_PE_PATH` untuk `7z.exe` atau binary Windows eksternal lokal lain (Opsi 2A): `inspect` wajib sukses tanpa crash, dan `run` wajib berjalan sejauh simbol M1 tersedia lalu menangkap simbol di luar M1 secara rapi dengan `[MISSING] ...` exit `127` (nol segfault).

### Gerbang Verifikasi Wajib di Akhir Setiap Wave
- `cargo +nightly miri test -p portable-executable -p windows-runtime` (0 UB, 0 leak, 0 pelanggaran strict provenance)
- `cargo test --workspace` (unit test + integration test fixture PE64 wave terkait + regresi M0)
- `cargo clippy --workspace --all-targets -- -D warnings` (0 warning)
- Audit statis: nol `#[allow(...)]`, nol `.unwrap()`/`.expect()`, nol kata `dolphin`/`shadow` di luar header copyright, dan 100% file `.rs` diawali `// Copyright (c) budicuy by dolphin developer 2026`.

---

## 6. Catatan Transisi M1 → M2 (Jembatan Vulkan & Wayland)

Pada M2, desain jembatan `libvulkan.so.1` (`VK_KHR_win32_surface` / `HWND` → `VK_KHR_wayland_surface` / `wl_surface`) akan dievaluasi secara khusus dengan membandingkan:
1. **Opsi (a) — Proses/sidecar terpisah dengan *shared-memory ring buffer*:** menjaga `win64-runner` tetap 100% ELF statis `#![no_std]`, namun butuh perancangan ring buffer sinkron untuk command Vulkan frekuensi tinggi agar bebas bottleneck IPC per-call.
2. **Opsi (b) — Binary runner grafis terpisah yang memanggil `libvulkan.so.1` *in-process*:** latensi pemanggilan Vulkan nol IPC (terbaik untuk performa DX11/DX12), sementara 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]` tanpa `libc` dan lulus Miri.

Karena Loader M1 sudah mendukung `BuiltinModuleRegistry` (hook modul virtual host), M2 dapat langsung mendaftarkan `vulkan-1.dll` melalui antarmuka yang sama tanpa merombak loader M1.

---

## 7. Diserahkan ke Tahap Implementasi (Builder)
- Pembagian detail sub-modul internal `msvcrt_api.rs` dan urutan implementasi fungsi `UNWIND_CODE` yang jarang muncul (selama prolog standar `clang`/MSVC/MinGW tertutup dan teruji).
- Tata letak internal antrean lock-free / `AtomicU32` pada `SRWLock` dan `ConditionVariable` (selama bebas deadlock, bebas busy-spin berlebihan, dan lulus stress test producer-consumer multi-thread di `threads_sync_vm_test.exe`).
- Implementasi tepat daftar syscall direktori case-insensitive (`getdents64`) di `linux-host/src/filesystem.rs`.
