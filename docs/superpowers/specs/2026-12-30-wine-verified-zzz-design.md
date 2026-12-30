# Desain Arsitektur: Wine-Verified ZZZ v3.4.0 & HSR Zero-Regression (`wine-verified-zzz`)

## 1. Tujuan & Latar Belakang (Intent & Why)

Implementasi sebelumnya pada branch `feat/wine-contract-core` (+12.800 baris dari `main` `bc998c1`) menghasilkan 3 regresi berlapis pada **Honkai: Star Rail (HSR)** yang berjalan normal di `main` (`bc998c1`), dan belum menembus **Zenless Zone Zero (ZZZ) v3.4.0** melewati `mhypbase.dll`:

1. **Regresi #1 (`711c489`, diperbaiki di `eb99b85`):** penghapusan `set_stack_range(resolved_limit, resolved_base)` di `bootstrap.rs` memicu `SIGSEGV` Boehm GC di `GameAssembly.dll+0x3f40c1d`.
2. **Regresi #2 (`74f6d54`, aktif):** `k32_enum_process_modules` tetap mengembalikan 45+ entri `builtins().entries()` (termasuk 35+ pointer sentinel ELF host `0x55...` yang bukan image PE64 dan tidak dimuat game), sementara `get_module_file_name_w` mulai mengembalikan `C:\windows\system32\<dll>.dll` untuk sentinel tersebut → `mhypbase.dll` HSR memvalidasi, gagal, dan memicu teardown (`CloseThreadpool*` + `exit(231)` / `AkSoundEngine.dll+0x1a539d` `abort()`).
3. **Regresi #3 (`9f22243`, aktif):** `ws2_event_select` menjalankan `set_socket_nonblocking(fd, event != 0 && mask != 0)`, melanggar kontrak Wine/Windows sehingga `WSAEventSelect(s, NULL, 0)` dari `libcurl` mereset mode non-blocking dan menyebabkan `ws2_recv` hang permanen di `poll(..., -1)`.

Tujuan desain ini adalah membangun ulang kompatibilitas ala Wine pada **worktree baru bersih dari `main` (`bc998c1`)** berlandaskan langsung pada kontrak kode sumber Wine (`dolphin-proton/build/src/wine-cachyos/`), dengan alur kerja **Sandbox-First**: seluruh solusi dicari error-nya dan dibuktikan dulu di folder sementara `/tmp/ds_lab` sampai **HSR 100% tanpa regresi (3×/3×)** dan **ZZZ v3.4.0 benar-benar masuk layar login DX11 dengan bukti screenshot asli** sebelum satu baris pun ditulis ke worktree baru.

---

## 2. Goals, Non-Goals, dan Anti-Goals

### Goals
1. **HSR Zero-Regression Gate (3×/3×):** pada prefix bersih baru (salinan read-only DXVK `msvcrt`-linked + 3 flag M3 `--emulate-parent-process=steam.exe --block-first-net-req --stub-wintrust`, tanpa menyalin `/tmp/hsr_live/user_registry.bin`, dengan akses internet aktif ke server HoYoverse), `StarRail.exe` harus lolos **3× berturut-turut** mencapai seluruh sinyal berikut dalam batas waktu wajar:
   - `[SCM] CreateServiceW("HoYoProtect", ...)` + `[SCM] StartServiceW(...) -> RUNNING` + `[DEVIO] dev="hoyoprotect" ioctl=0x81004000`
   - `Startup RegisterInputSystem.` + `[AUDIO] WASAPI`
   - `[VISUAL] vkQueuePresentKHR frame=#60` (minimal 60 frame tanpa hang/crash proses utama)
   - Baris log SDK Unity/HoYoPass `EventDispatcher: into InitResult` dan `EventDispatcher: into LoginResult` (sebagaimana terbukti pada baseline `main` `bc998c1` di `/tmp/hsr_main_ref.log`; crash proses anak `zf_cef.dll` yang pre-existing di `main` tidak mematikan proses utama).
2. **ZZZ v3.4.0 Login Screen Proof (100%):** `ZenlessZoneZero.exe -force-d3d11` di `/mnt/SSD_Data/GAME/ZZZ/` pada prefix bersih baru (DXVK `msvcrt`-linked + `steam.exe` shim di `C:\windows\system32\steam.exe`, online) berjalan melewati `mhypbase.dll` dan inisialisasi Unity DX11/DXVK hingga **menampilkan layar login ZZZ secara nyata di KDE Wayland**, dibuktikan dengan **screenshot PNG asli via `/usr/bin/spectacle`** yang diverifikasi secara visual.
3. **Alur Sandbox-First:** semua pencarian error dan pembuktian dilakukan di folder sementara `/tmp/ds_lab` (salinan detached dari `main` `bc998c1`) sebelum menyentuh worktree produksi baru `.worktrees/wine-verified-zzz`.
4. **Kepatuhan Penuh `AGENTS.md` di Worktree Baru:** `#![no_std]` di 4 crate inti, header baris 1 (`// Copyright (c) budicuy by dolphin developer 2026`), nol `#[allow(...)]`, nol `.unwrap()`/`.expect()` di kode produksi crate inti, `// SAFETY:`, kernel-doc, `size_of`/`offset_of!` asserts, Miri 0 UB / 0 leak (`portable-executable` & `windows-runtime`), `clippy --workspace --all-targets -- -D warnings` bersih, dan TDD unit test untuk setiap kontrak Wine & bug regresi.
5. **Isolasi Branch:** seluruh kode produksi hidup di worktree baru `.worktrees/wine-verified-zzz` (branch `feat/wine-verified-zzz` dari `bc998c1`), **nol merge ke `main`** sampai pengguna menginstruksikan secara eksplisit setelah HSR 3/3 + screenshot layar login ZZZ lolos 100%.

### Non-Goals
- Tidak melakukan merge ke `main` maupun mengubah working tree `main` (`/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`).
- Tidak mengubah referensi read-only: `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`, `.worktrees/zzz-dx11-login`, `.worktrees/wine-contract-core`.
- Tidak menyentuh file game asli (`/mnt/SSD_Data/GAME/HSR/`, `/mnt/SSD_Data/GAME/ZZZ/`) maupun `/tmp/hsr_live/user_registry.bin` (SHA-256 wajib tetap `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`).
- Tidak mendukung mode DX12 untuk ZZZ pada fase ini (target eksplisit adalah DX11 `-force-d3d11` via DXVK).
- Tidak membangun full Steam client IPC (hanya `steam.exe` PE64 shim clean-room).

### Anti-Goals
- Dilarang menulis kode besar langsung ke `.worktree` sebelum seluruh solusi teruji di `/tmp/ds_lab`.
- Dilarang membocorkan pointer sentinel ELF host (`0x55...`) atau modul builtin yang belum dimuat ke `PEB->Ldr`, `EnumProcessModules[Ex]`, atau `GetModuleFileNameW`.
- Dilarang melanggar state machine socket Wine (`WSAEventSelect` tidak pernah mengembalikan socket ke mode blocking).
- Dilarang mengklaim selesai tanpa bukti screenshot layar login ZZZ yang jelas dan verifikasi HSR 3/3 dari binary worktree baru.

---

## 3. Batasan Lingkungan & Teknis (Constraints)

- **Baseline:** commit `main` `bc998c1`.
- **Lingkungan Grafis & Jaringan:** KDE Wayland (`WAYLAND_DISPLAY=wayland-1`, `XDG_RUNTIME_DIR=/run/user/1000`, `DISPLAY=:0`) dengan koneksi internet aktif ke server HoYoverse; tangkap layar memakai `/usr/bin/spectacle -b -n -o <path.png>`.
- **DXVK untuk Prefix Uji:** menyalin **read-only** `d3d11.dll` (7.0M) dan `dxgi.dll` (5.1M) dari `/tmp/hsr_live/drive_c/windows/system32/` (versi `msvcrt`-linked, tidak mengimpor `api-ms-win-crt-locale-l1-1-0.dll!_create_locale`) ke prefix uji sementara di `/tmp/...`.
- **Non-interactive stdin:** setiap peluncuran game di shell wajib mengalihkan `< /dev/null` agar tidak terhenti `SIGTTIN`.
- **ptrace_scope = 1:** diagnosis memakai `strace -f` saat launch, `--trace-loader`, `--trace-module`, crash handler built-in, dan `objdump`.
- **Aturan `AGENTS.md`:** file produksi `<= 1000` baris (`<= 1200` total termasuk unit test), `#![no_std]` di 4 crate inti, nol `#[allow]`, nol `.unwrap()`/`.expect()` di kode produksi crate inti.
- **Catatan test baseline:** `wayland-runner` memiliki `win32::user32::tests` yang berbagi global queue sehingga dijalankan dengan `-- --test-threads=1` (lulus 54/54).

---

## 4. Pendekatan yang Dipertimbangkan & Keputusan

### Pendekatan 1 (DIPILIH): *Sandbox-First Wine-Invariant Rebuild*
- **Fase 1 (Sandbox `/tmp/ds_lab`):** buat clone/worktree sementara detached di `/tmp/ds_lab` dari `main` (`bc998c1`). Bangun dan uji kontrak Wine secara bertahap satu subsistem per langkah sambil memetakan setiap hambatan nyata ZZZ v3.4.0 sampai **HSR 3/3 stabil + ZZZ v3.4.0 masuk layar login + screenshot PNG terverifikasi**.
- **Fase 2 (Worktree Baru `.worktrees/wine-verified-zzz`):** setelah seluruh jalur terbukti 100% di `/tmp/ds_lab`, buat worktree baru dari `main` (`bc998c1`) dan implementasikan ulang solusi secara bersih sesuai `AGENTS.md` dalam commit kecil per subsistem, dengan **Dual Gate (HSR 3/3 + ZZZ)** dan unit test / clippy / Miri di tiap tahap, lalu verifikasi screenshot layar login ZZZ dari binary worktree baru.
- **Alasan dipilih:** nol beban kode spekulatif dari branch lama, setiap baris kode di worktree baru memiliki alasan & bukti empiris, risiko regresi pada HSR = nol.

### Pendekatan 2 (DITOLAK): *Selective Salvage dari `feat/wine-contract-core` via Sandbox*
- Menyalin `feat/wine-contract-core` ke `/tmp/ds_lab`, memperbaiki 2 bug regresi, lalu menambahkan kekurangan ZZZ.
- **Alasan ditolak:** membawa ~12.800 baris perubahan lama (termasuk eager materialization 30+ DLL & 16 deferred minor) yang sebagian belum terbukti diperlukan dan memperluas permukaan regresi tersembunyi.

---

## 5. Arsitektur Kontrak Wine yang Diterapkan (Berbasis Kode Sumber `wine-cachyos`)

Seluruh desain mengikuti 6 blok kontrak yang diverifikasi langsung pada kode sumber Wine dan artefak `dolphin-proton` (READ-ONLY):

### Blok 1: Single Process `PEB` + `ProcessParameters` + Thread Stack Range
- Satu `ProcessPeb` bersama antar semua thread proses; `PEB->ProcessParameters` terisi DOS path nyata (`ImagePathName`, `CommandLine`, `CurrentDirectory`, `WindowTitle`).
- **Invarian wajib thread child:** `run_child_bootstrap_and_return` wajib tetap memanggil `set_stack_range(resolved_limit, resolved_base)` (mencegah `SIGSEGV` Boehm GC pada HSR & ZZZ) dan `set_teb_base(ctx.teb().self_pointer)`.

### Blok 2: Single Source of Truth `PEB->Ldr` & Real PE64 Builtins (Anti-Regresi HSR)
- **Kontrak Wine (`kernelbase/debug.c:1182`, `kernelbase/loader.c:301`, `ntdll/loader.c:3840`):**
  - `PEB->Ldr->InLoadOrderModuleList` (entry `0x138` byte pada slab `mmap` stabil, `Release` fence sebelum publish, unlink tanpa self-loop) adalah **satu-satunya sumber kebenaran** bagi:
    1. `K32EnumProcessModules` / `K32EnumProcessModulesEx`
    2. `GetModuleFileNameW` / `GetModuleFileNameA`
    3. `K32GetModuleInformation`
    4. `GetModuleHandleEx[A/W](FROM_ADDRESS)` dan `NtQueryVirtualMemory(MemoryMappedFilenameInformation)`
  - **Penanganan Builtin & Non-Core Stubs *(keputusan desain arsitek)*:**
    - `K32EnumProcessModules[Ex]` **hanya** membaca `PEB->Ldr` (tidak lagi men-dump seluruh 45+ entri `builtins().entries()`).
    - **Tidak ada sentinel pointer ELF host (`0x55...`)** yang boleh masuk ke `PEB->Ldr`, `EnumProcessModules`, atau `GetModuleFileNameW`.
    - Builtin inti yang dimuat sejak awal (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`) dipetakan sebagai citra PE64 valid di guest VA arena (`< 0x5000_0000_0000`) dan ditautkan ke `PEB->Ldr`.
    - Builtin non-inti (termasuk `dwrite.dll` yang tetap menjaga slot `0x32` di `handles.rs`) **tidak** dipromosikan ke `PEB->Ldr` sebelum diminta oleh guest; ketika guest benar-benar memanggil `LoadLibrary[Ex]` / `GetModuleHandle[Ex]` untuk builtin tersebut, loader mempromosikannya secara lazy ke citra PE64 valid di `< 0x5000_0000_0000` dan menautkannya ke `PEB->Ldr` sehingga `GetModuleFileNameW` / `K32GetModuleInformation` langsung konsisten seperti Wine. Builtin yang belum pernah diminta tetap tersembunyi dari `PEB->Ldr` dan `EnumProcessModules`.
- **Citra PE64 Builtin Memori ↔ Disk (terverifikasi pada `dolphin-proton` `x86_64-windows/ntdll.dll`):**
  - Citra PE64 `ntdll.dll` di memori (`DllBase`) dan berkas disk `C:\windows\system32\ntdll.dll` memakai layout PE64 modern Wine yang identik: **`e_lfanew = 0x78`**, **`b"Wine builtin DLL\0"`** (zero-padded di offset `0x40..0x60`), dan **`b"PE\0\0"`** di offset `0x78` (terverifikasi langsung pada binary `dolphin-proton/build/stage/wine/usr/lib/wine/x86_64-windows/ntdll.dll`, bukan layout `.so` legacy `0x60` di `map_so_dll`).
  - Default aktif untuk `ntdll.dll` agar ZZZ langsung mengikuti jalur `dolphin-proton`; di Fase 1 (`/tmp/ds_lab`) diverifikasi serempak terhadap HSR Gate 3/3 (bila HSR terbukti memerlukan mode non-marker, pisahkan dengan flag CLI eksplisit; bila HSR 3/3 lolos langsung, pertahankan default aktif).

### Blok 3: Guest VA Arena, `VirtualAlloc` 64 KiB Alignment, & NT Syscall Trap
- **Memori (`ntdll/unix/virtual.c:300`):**
  - `VirtualAlloc(NULL, ...)` menjamin alignment `64 KiB` (`0x1_0000`) dan alokasi berada di bawah batas guest VA `< 0x5000_0000_0000`.
  - Loader PE mempertahankan proteksi RWX bila section PE aslinya menandai `IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`.
- **NT Syscall Trap & Dispatch:**
  - `ensure_fsgsbase_initialized()` dipanggil sebelum mengaktifkan `PR_SET_SYSCALL_USER_DISPATCH` (SUD) per-thread.
  - Crash handler menangani `TRAP_TRACE` (clear TF) dengan aman.
  - Dispatch SSN NT mencakup kelas yang terbukti dipanggil `mhypbase.dll` / runtime Windows:
    - `NtQuerySystemInformation`: class `0`, `1`, `2`, `3`, `5`, `11`, `35`, `76` (SMBIOS), `103`
    - `NtQueryInformationProcess`: class `0` (`ProcessBasicInformation` + `InheritedFromUniqueProcessId`), `7`, `27`, `30`, `31`, `43` (menolak invalid handle dengan `STATUS_INVALID_HANDLE`)
    - `NtProtectVirtualMemory` (`0x50`), `NtSetInformationProcess` (`0x1C`)
    - `NtReadVirtualMemory` / `NtWriteVirtualMemory` (self-process aman via `process_vm_readv`/`process_vm_writev`, zero `SIGSEGV`, checked overflow)
    - `NtQueryInformationThread` / `NtSetInformationThread` (class `17` `ThreadHideFromDebugger`)
    - `NtQueryObject` (`0`/`1`/`2`), NT Registry & NT File/Section API sesuai kebutuhan yang terverifikasi di Fase 1 (`/tmp/ds_lab`).

### Blok 4: `steam.exe` Shim Clean-Room, Parent PID Nyata, CLI Matrix, & Prefix Disk Layout
- **Launcher & Shim (`dolphin-proton/rules/zzz.json`, `win32/exe/steam/main.rs`):**
  - `C:\windows\system32\steam.exe` (PE64 `#![no_std]` clean-room, `tools/steam-shim/`) memanggil `CreateProcessW` dengan inherited handles & working directory, menunggu proses anak selesai, dan meneruskan exit code.
  - CLI `--use-steam-shim` (dan `--steam-shim-path`) men-stage `steam.exe` secara atomik ke `drive_c/windows/system32/steam.exe` lalu meluncurkan target melaluinya.
- **Matriks CLI & Pewarisan Flag *(keputusan desain arsitek)*:**
  - **HSR** tetap dijalankan dengan 3 flag M3 (`--emulate-parent-process=steam.exe --block-first-net-req --stub-wintrust`) — menjaga kompatibilitas penuh dengan baseline `main`.
  - **ZZZ v3.4.0 (`-force-d3d11`)** dijalankan dengan `--use-steam-shim` **tanpa** `--block-first-net-req` dan **tanpa** `--stub-wintrust` (persis `dolphin-proton/rules/zzz.json`).
  - `is_system32_process()` melewati baik `BLOCK_FIRST_REQ` maupun `STUB_WINTRUST` (agar `C:\windows\system32\steam.exe` tidak terkena blokir jaringan maupun stub trust).
  - Bila `--use-steam-shim` digabung dengan `--block-first-net-req`, runner meneruskannya **one-hop** hanya ke proses anak langsung (dan tidak mewariskan `BLOCK_FIRST_REQ` ke cucu).
  - Bila `--use-steam-shim` digabung dengan `--emulate-parent-process`, `--use-steam-shim` diprioritaskan dan `--emulate-parent-process` dilepas untuk anak karena parent nyata sudah `C:\windows\system32\steam.exe`.
- **Cross-Process Registry & Prefix Disk Layout:**
  - Setiap proses anak yang diluncurkan runner mendaftarkan `(pid, ppid, dos_image_path)` ke registry IPC prefix agar `NtQIP(0/27/43)` dan `QueryFullProcessImageNameW` pada ZZZ membaca parent nyata `C:\windows\system32\steam.exe`.
  - Menyiapkan `C:\windows\system32\catroot\{127d0a1d-4ef2-11d1-8608-00c04fc295ee}\` dan berkas PE64 core di `C:\windows\system32\` yang dibaca dari disk oleh game/anti-cheat (minimal & identik dengan citra memori).

### Blok 5: State Machine Socket AFD ala Wine (`ws2_32`, `server/sock.c:3049–3161`)
- **Aturan State Machine Non-Blocking (100% identik Wine):**
  - Socket baru mulai dengan `nonblocking = false`, `event_mask = 0` (OS fd memakai `SOCK_NONBLOCK | SOCK_CLOEXEC` agar blocking I/O selalu dapat diinterupsi timeout dan `closesocket`).
  - `WSAEventSelect(sock, hEvent, lNetworkEvents)`: **selalu** menetapkan `nonblocking = true` — **termasuk saat `hEvent == NULL && lNetworkEvents == 0`**.
  - `WSAAsyncSelect(sock, ...)`: **selalu** menetapkan `nonblocking = true`.
  - `ioctlsocket(sock, FIONBIO, &val)`:
    - jika `val != 0`: `nonblocking = true`, return `0`.
    - jika `val == 0`: bila `event_mask != 0` return `SOCKET_ERROR` dengan `WSAEINVAL (10022)`; bila `event_mask == 0` set `nonblocking = false`, return `0`.
- **Timeout & Wakeup:**
  - Blocking `recv`/`recvfrom`/`send`/`sendto`/`accept`/`connect` menunggu via `sys_poll` terhadap `(fd, cancel_fd)` dengan deadline dari `SO_RCVTIMEO`/`SO_SNDTIMEO`, mengembalikan `WSAETIMEDOUT (10060)` saat timeout dan `WSAEINTR (10004)` saat `closesocket()` dari thread lain membangunkan `cancel_fd`.
  - Export ganda (nama + ordinal), translasi `MSG_*` & `IPPROTO_TCP` keepalive & `IPV6_V6ONLY` & `SO_LINGER`/`SO_DONTLINGER`, multi-IP `getaddrinfo`/`freeaddrinfo`, dan `is_system32_process()` bypass untuk `BLOCK_FIRST_REQ`.

### Blok 6: `wintrust`/`crypt32`/`advapi32` & Celah Dinamis ZZZ (`FindResourceExW`, DX11/DXVK, dll.)
- **Kebijakan `wintrust` saat `--stub-wintrust` mati *(keputusan desain arsitek — minimal-first, diverifikasi di Fase 1)*:**
  - Mulai dari perilaku minimal ala Wine: `CryptCATAdminAcquireContext[2]` memastikan `C:\windows\system32\catroot\{127d0a1d-4ef2-11d1-8608-00c04fc295ee}` ada, `CryptCATAdminEnumCatalogFromHash` memindai `.cat` di `catroot` → `ERROR_NOT_FOUND (1168)` bila kosong, dan `WinVerifyTrust[Ex]` → `TRUST_E_NOSIGNATURE` bila tak bertanda tangan (dengan `--stub-wintrust` tetap bekerja penuh untuk HSR).
  - Verifikasi Authenticode PE digest / PKCS#7 / `WTHelper*` penuh **hanya** ditambahkan jika log `--trace-module=wintrust` di Fase 1 (`/tmp/ds_lab`) membuktikan ZZZ/mhypbase memerlukannya (bukan ditambahkan secara spekulatif).
- **ANSI SCM & API Dinamis ZZZ:**
  - ANSI SCM wrappers (`OpenSCManagerA`, `CreateServiceA`, `OpenServiceA`, `StartServiceA`, `ChangeServiceConfigA`, `QueryServiceConfigW`).
  - `KERNEL32.dll!FindResourceExW`, `SetProcessAffinityMask`, dan fungsi resource/compat ANSI terkait (`FindResourceExA`, `EnumResource*`, dll.) yang sudah terbukti dibutuhkan `mhypbase.dll` ZZZ.
  - **Penemuan empiris lanjutan di Fase 1 (`/tmp/ds_lab`):** setiap simbol, syscall NT, COM/DXGI/D3D11/WinHTTP/UI/audio gap yang muncul setelah `mhypbase.dll` ZZZ berhasil dilewati akan didiagnosis secara empiris (sesuai `AGENTS.md` §9) dan diselesaikan berdasarkan perilaku nyata Wine sampai **layar login ZZZ tampil penuh di Wayland**.

---

## 6. Protokol Verifikasi & Gerbang Kualitas (Dual Gate)

### Fase 1 — Laboratorium Sandbox (`/tmp/ds_lab`)
1. Buat `/tmp/ds_lab` sebagai clone/worktree sementara detached dari `main` (`bc998c1`) — terpisah total dari repo & `.worktrees/`.
2. Siapkan dua prefix uji sementara bersih:
   - `/tmp/lab_hsr_pfx` (salinan read-only `d3d11.dll` + `dxgi.dll` dari `/tmp/hsr_live/drive_c/windows/system32/`).
   - `/tmp/lab_zzz_pfx` (salinan read-only `d3d11.dll` + `dxgi.dll` yang sama).
3. Terapkan & uji Blok 1 → Blok 6 + penemuan lanjutan ZZZ secara bertahap di `/tmp/ds_lab`.
4. **Syarat Lulus Fase 1 (wajib 100% sebelum membuat `.worktrees/wine-verified-zzz`):**
   - **HSR Gate:** 3× run berturut-turut pada `/tmp/lab_hsr_pfx` mencapai seluruh sinyal Goal 1 (`SCM` + `DEVIO(0x81004000)` + `Startup RegisterInputSystem.` + `WASAPI` + `vkQueuePresentKHR frame=#60` + `InitResult`/`LoginResult`, 0 crash proses utama, 0 hang, 0 flaky).
   - **ZZZ Gate:** `ZenlessZoneZero.exe -force-d3d11` melalui `steam.exe` shim di `/tmp/lab_zzz_pfx` mencapai `vkQueuePresentKHR` berkelanjutan dan menampilkan **layar login ZZZ** di KDE Wayland, ditangkap dengan `/usr/bin/spectacle -b -n -o /tmp/lab_zzz_login.png` dan **diverifikasi visual via `read_file`** (bukan layar hitam/blank/crash).

### Fase 2 — Implementasi Bersih di Worktree Baru (`.worktrees/wine-verified-zzz`)
1. Hapus `/tmp/ds_lab` setelah seluruh peta solusi final terdokumentasi dan di-port (tidak meninggalkan sampah worktree).
2. Buat worktree baru `.worktrees/wine-verified-zzz` (branch `feat/wine-verified-zzz`) dari `main` (`bc998c1`), dan salin dokumen desain ini ke `docs/superpowers/specs/` di dalam worktree baru.
3. Port solusi final dari Fase 1 dalam commit-commit kecil per subsistem secara TDD (RED → GREEN), patuh 100% `AGENTS.md`:
   - Unit test khusus untuk setiap invariant Wine & regresi:
     - `EnumProcessModules` + `GetModuleFileNameW` hanya mengembalikan modul dari `PEB->Ldr` (0 sentinel host `0x55...`).
     - `WSAEventSelect(sock, 0, 0)` tetap mempertahankan `nonblocking == true`; `ioctlsocket(FIONBIO, 0)` ditolak `WSAEINVAL` saat `mask != 0` dan berhasil saat `mask == 0`.
     - Child thread `set_stack_range` + `set_teb_base` terisi.
     - `VirtualAlloc(NULL, ...)` 64 KiB aligned & `< 0x5000_0000_0000`.
     - `PEB->ProcessParameters`, NT syscall trap, `steam.exe` shim + parent PID IPC, `FindResourceExW` + API ZZZ terverifikasi.
   - `cargo clippy --workspace --all-targets -- -D warnings` → 0 warning.
   - Miri pada `portable-executable` & `windows-runtime` → 0 UB, 0 leak.
   - Seluruh unit test & integration test workspace lulus (`wayland-runner` `user32` dengan `--test-threads=1`).
4. **Verifikasi Akhir dari Binary Release `.worktrees/wine-verified-zzz`:**
   - Jalankan **HSR Gate 3×/3×** pada prefix bersih baru.
   - Jalankan **ZZZ v3.4.0 (`-force-d3d11`)** pada prefix bersih baru → tangkap screenshot layar login asli dengan `/usr/bin/spectacle` → verifikasi visual lewat `read_file` dan tampilkan kepada pengguna.
   - Verifikasi `sha256sum /tmp/hsr_live/user_registry.bin` tetap `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`.
   - Verifikasi `main` tetap di `bc998c1` tanpa perubahan apa pun.

---

## 7. Ruang Keputusan Builder (Left to the Builder)

- Penamaan modul internal dan pemecahan file agar tetap `<= 1000` baris produksi (`<= 1200` total) sesuai `AGENTS.md`.
- Struktur persis test unit/integrasi selama seluruh invariant di Bagian 5 & 6 tercakup.
- Implementasi konkret untuk API tambahan ZZZ yang baru muncul secara empiris di Fase 1 (`/tmp/ds_lab`), dengan syarat selalu merujuk ke perilaku nyata Wine (`dolphin-proton/build/src/wine-cachyos/`) dan lulus Dual Gate.
- Detail argumen `spectacle` agar jendela layar login ZZZ tertangkap bersih tanpa tertutup jendela lain.
