# Desain Arsitektur Inti Kontrak Wine (Kompatibilitas Multi-Game Clean-Room)

**Tanggal:** 2026-12-30
**Repositori Target:** `Dolphin-Shadow` (di-branch bersih dari `main` @ `bc998c1` ke worktree baru; `.worktrees/zzz-dx11-login` dipertahankan read-only sebagai referensi pembelajaran)
**Referensi Read-Only yang Dianalisa:** `dolphin-proton` (basis Wine-CachyOS 11.0 + launcher/prefix/PE64/unixlib Rust)
**Status:** Siap untuk Persetujuan Pengguna (Tinjauan Builder Selesai)

---

## 1. Tujuan & Alasan Desain

Upaya inkremental sebelumnya untuk menjalankan game Windows modern dengan anti-cheat user-space (khususnya Zenless Zone Zero v3.4.0 mode DX11 `-force-d3d11`) mengungkap celah sistemik: `Dolphin-Shadow` telah mengimplementasikan banyak API Win32/DXVK/Wayland secara individual di memori, namun masih melanggar **kontrak ABI inti Windows/Wine pada proses, loader, filesystem, syscall, jaringan, dan verifikasi katalog** yang diperiksa bersamaan oleh game nyata dan modul anti-cheat.

Secara khusus, audit terhadap `dolphin-proton` (termasuk log `strace` langsung ZZZ v3.4.0 yang tembus ke layar login secara bersih lewat `C:\windows\system32\steam.exe` tanpa memasang `HoYoKProtect.sys`) dibandingkan dengan `Dolphin-Shadow` (`main` + `.worktrees/zzz-dx11-login` + eksperimen Round 45) membuktikan bahwa kegagalan berasal dari enam kontrak fondasi yang terputus bersamaan:
1. Worker thread mengalokasikan `PEB` kosong baru alih-alih berbagi `PEB` proses tunggal, seluruh string `PEB->ProcessParameters` bernilai NULL, dan `PEB->Ldr` bersifat statis, terpotong (`0x70` byte), serta tidak memuat DLL hasil `LoadLibrary`.
2. `drive_c/windows/system32/` tidak memiliki satu pun file PE di disk (`ntdll.dll`, `kernel32.dll`, `steam.exe`, `catroot/{127d0a1d-...}/`), sementara `GetModuleFileName*`, `GetModuleHandleEx*(FROM_ADDRESS)`, dan `K32GetModuleInformation` gagal pada seluruh modul builtin.
3. Tabel ekspor PE `ntdll.dll` hanya mengekspos 20 dari 47 simbol yang sudah diimplementasikan, 10 ekspor `Zw*` tidak memiliki pasangan `Nt*`, serta `NtQueryInformationProcess(0/27/43)` dan `NtQuerySystemInformation(76)` (`RSMB`) belum tersedia.
4. Intersepsi instruksi `syscall` langsung memakai rentang RIP `seccomp-bpf` yang di-hardcode `[0x1_4000_0000, 0x1_6000_0000)`, sehingga `syscall` langsung dari dalam DLL yang dimuat atau buffer `VirtualAlloc` lolos dan dieksekusi sebagai syscall mentah kernel Linux.
5. Peluncuran melalui shim `steam.exe` nyata tetap melaporkan `parent_pid = 0` di snapshot proses (belum ada metadata induk/image lintas-proses), dan `wayland-runner` meneruskan path Linux mentah sebagai `argv[0]` di `GetCommandLineW`.
6. `ws2_32.dll` me-resolve 35 API BSD inti (`setsockopt`, `ioctlsocket`, `recv`, `connect`, dll.) hanya lewat ordinal (bukan nama), memetakan `EAGAIN` dari `SO_RCVTIMEO` socket blocking ke `WSAEWOULDBLOCK` alih-alih `WSAETIMEDOUT` (menyebabkan `ws2_recv` hang tanpa batas pada koneksi TLS/HTTP), gagal pada `getsockopt(SO_RCVTIMEO)`, serta `wintrust.dll` langsung menggagalkan `CryptCATAdminAcquireContext`/`CalcHash` saat `STUB_WINTRUST=0`.

**Alasan perancangan ulang:** Alih-alih menumpuk tambalan khusus per-game, kita membangun ulang keenam kontrak ABI inti ini secara bersih dari `main` di dalam arsitektur 5-crate clean-room Rust `Dolphin-Shadow`. Dengan begitu, setiap game maupun modul anti-cheat yang tidak dimodifikasi melihat lingkungan proses, loader, filesystem, syscall, jaringan, dan verifikasi tanda tangan Windows yang utuh, sambil tetap mempertahankan performa `/dev/ntsync` langsung dan grafis Wayland-only.

---

## 2. Target (Goals), Non-Goals, dan Anti-Goals

### Target (Goals)
- **G1 — Inti Kontrak ABI Windows/Wine yang Utuh:** Mengimplementasikan seluruh 6 pilar arsitektur (Shared `PEB`/`Ldr`/`ProcessParameters`, Builtin PE64 Berbasis Disk & Tata Letak Prefix, `PR_SET_SYSCALL_USER_DISPATCH` Universal & NT API, Pohon Proses Nyata & `--use-steam-shim`, `ws2_32` Kelas Wine, serta `wintrust`/`crypt32`/`catroot` Nyata).
- **G2 — Eksekusi Game & Anti-Cheat Bersih Tanpa Modifikasi:** Dilarang mem-patch, meng-hook, atau mengotak-atik biner game maupun `mhypbase.dll`; mendukung peluncuran game secara alami melalui shim clean-room `C:\windows\system32\steam.exe`.
- **G3 — Isolasi Ilmiah Eksperimen DOS Stub Wine:** Menjaga `--compat-builtin-dos-stub` / `COMPAT_BUILTIN_DOS_STUB=1` murni sebagai flag eksperimen opt-in (default OFF = header PE Windows murni), yang jika aktif dimaterialisasi secara identik di disk maupun memori, sehingga pengujian langsung membuktikan apakah flag tersebut benar-benar diperlukan atau bisa dilepas dan diganti pendekatan alternatif.
- **G4 — Kepatuhan Penuh `AGENTS.md` & Nol Regresi:** Lulus `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +nightly miri test` pada `portable-executable` dan `windows-runtime`, seluruh unit/E2E test workspace (termasuk jaminan nol efek samping disk untuk `FlatLegacy`), serta mempertahankan kompatibilitas HSR 3D-world tanpa menyentuh `/mnt/SSD_Data/GAME/HSR/` maupun `/tmp/hsr_live/user_registry.bin`.
- **G5 — Target Validasi Langsung:** Menguji ZZZ v3.4.0 (`-force-d3d11`) meluncur bersih lewat `--use-steam-shim` serta memeriksa trace runtime eksak (baik dengan `COMPAT_BUILTIN_DOS_STUB=0` maupun `=1`) guna memastikan stabilitas jaringan (nol hang `ws2_recv`) dan alur anti-cheat.

### Non-Goals
- **NG1:** Tidak membangun daemon `wineserver`; sinkronisasi tetap langsung melalui `/dev/ntsync` kernel Linux.
- **NG2:** Tanpa fallback Fsync/Esync, tanpa backend X11, dan tanpa dukungan WoW64 32-bit.
- **NG3:** Tidak ada mesin aturan/profil game JSON/TOML di dalam runner (`wayland-runner` tetap murni CLI/env sesuai keputusan pengguna).
- **NG4:** Tidak mengeksekusi driver kernel `.sys` (`DriverMode::Host` tetap dicadangkan/belum diimplementasikan; `DriverMode::Safe` Virtual SCM tetap default).
- **NG5:** Tidak mengimplementasikan `secur32.dll` (Schannel) maupun `wininet.dll` secara penuh pada proyek ini (ditunda kecuali trace langsung membuktikan game target membutuhkannya).
- **NG6:** Tidak memigrasikan seluruh 64 DLL builtin menjadi biner PE64 eksternal terkompilasi `x86_64-pc-windows-msvc` (hanya shim mandiri `steam.exe` yang dikompilasi sebagai biner PE64).

### Anti-Goals (Kondisi Gagal Sekalipun Game Berhasil Jalan)
- **AG1:** Melakukan hardcode judul game, nama executable, hash biner, atau nama modul anti-cheat di dalam `crates/`.
- **AG2:** Menggunakan kata `dolphin` atau `shadow` (case-insensitive) pada nama crate, modul, tipe, fungsi, variabel, nama binary, `Cargo.toml`, maupun output CLI (`AGENTS.md` §2).
- **AG3:** Menanamkan string `"Wine builtin DLL\0"` secara permanen/default pada header PE alih-alih mengisolasinya di balik flag eksperimen opt-in.
- **AG4:** Menambahkan `#[allow(...)]`, `.unwrap()`, `.expect()`, ketergantungan `std`/`libc` pada 4 crate inti `#![no_std]`, atau membuat file melebihi batas `AGENTS.md` §10 (`<= 600` soft / `<= 1000` baris produksi hard / `<= 1200` total).
- **AG5:** Mengubah repositori referensi read-only `dolphin-proton`, `.worktrees/zzz-dx11-login`, `/mnt/SSD_Data/GAME/HSR/`, maupun `/tmp/hsr_live/user_registry.bin`.

---

## 3. Batasan Wajib (`AGENTS.md` & Batas Workspace)

1. **Topologi 5 Crate Tetap:**
   - `crates/portable-executable` (`#![no_std]`, terverifikasi Miri)
   - `crates/windows-runtime` (`#![no_std]`, terverifikasi Miri)
   - `crates/linux-host` (`#![no_std]` + `alloc`, syscall mentah Linux x86-64, hanya `/dev/ntsync`)
   - `crates/executable-runner` (`#![no_std]`, `#![no_main]`, biner headless statis `win64-runner`)
   - `crates/wayland-runner` (`std` + glibc, adapter Wayland/Vulkan/PipeWire/OpenSSL/evdev `win64-wayland-runner`)
2. **Standar Kualitas Kode & ABI:**
   - Baris pertama setiap file `.rs` wajib persis: `// Copyright (c) budicuy by dolphin developer 2026`.
   - Nol supresi lint, nol `.unwrap()`/`.expect()`, komentar `// SAFETY:` di atas setiap blok `unsafe`, dan dokumentasi ala Linux kernel-doc pada item non-trivial.
   - Newtype domain (`#[repr(transparent)]`) dan struct ABI fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, tanpa `usize`/`isize`) dengan compile-time assertion `size_of` dan `offset_of!`.
   - Siklus TDD ketat (tulis test gagal terlebih dulu; cakupan happy path + boundary/edge case + error path; penamaan `<komponen>_<skenario>_<hasil_diharapkan>`).
   - Dilarang memakai label historis/spesifik game (`wave*`, `phase*`, `round*`, `m1..m9`, nama judul game) di dalam `crates/`.
   - Disiplin debugging (`AGENTS.md` §9): gunakan `gdb`, `strace`, `llvm-symbolizer`, dan unwind `.pdata`, bukan loop tebak-tebakan crash handler.
3. **Isolasi Git:**
   - Worktree baru dibuat dari `main` (`bc998c1`) pada `.worktrees/wine-contract-core` dengan branch `feat/wine-contract-core` *(usulan saya — mudah diganti bila diinginkan)*.
   - `.worktrees/zzz-dx11-login` tetap utuh sebagai referensi read-only.

---

## 4. Opsi Pendekatan yang Dipertimbangkan

| Pendekatan | Ringkasan | Trade-Off | Keputusan |
|---|---|---|---|
| **Opsi A — Tambalan Kompatibilitas Terarah** | Menambal hanya pemblokir ZZZ langsung (`PEB` bersama, `ntdll.dll` di disk, `NtQIP(0)`, bug `ws2_32`) di atas `seccomp-bpf` dan stub statis saat ini. | Paling cepat menuju uji ZZZ pertama, tetapi mempertahankan rentang RIP `seccomp` hardcoded, tabel ekspor terpisah, tanpa pohon proses lintas-proses, dan rentan utang teknis per-game. | Ditolak |
| **Opsi B — Arsitektur Inti Kontrak Wine** | Membangun ulang 6 kontrak ABI inti (Shared `PEB`/`Ldr`, Builtin PE64 Berbasis Disk, `PR_SET_SYSCALL_USER_DISPATCH`, Pohon Proses IPC + `--use-steam-shim`, `ws2_32` kelas Wine, `wintrust`/`catroot` nyata) secara bersih di dalam 5 crate Rust. | Usaha menengah (milestone terstruktur), nol overhead daemon, kompatibilitas multi-game & anti-cheat tinggi, 100% patuh `AGENTS.md`, serta tetap membuka jalur evolusi ke DLL PE64 terkompilasi bila kelak diperlukan. | **Dipilih pengguna** |
| **Opsi C — Pemisahan Penuh PE64 + Unixcall** | Mengompilasi DLL OS sebagai biner PE64 `x86_64-pc-windows-msvc` mandiri di disk yang memanggil `linux-host` lewat satu gerbang unixcall (meniru `dolphin-proton` Phase 1/2). | Keaslian biner maksimal, tetapi menuntut perombakan besar pipeline build/packaging dual-target, memperlambat TDD/Miri, dan menduplikasi 64 builtin host yang sudah berjalan. | Ditolak saat ini (tetap kompatibel untuk masa depan) |

---

## 5. Arsitektur & Desain Detail (6 Pilar)

### Pilar 1 — Lingkungan Proses Terpadu (`PEB`, `ProcessParameters`, `PEB->Ldr` Dinamis, Introspeksi Builtin)

1. **Satu `PEB` Tunggal Dibagi ke Seluruh Thread:**
   - Mengganti alokasi `peb_mapping` per-thread (`owns_peb: true`) menjadi satu `ProcessPeb` milik proses yang dialokasikan sekali saat inisialisasi proses di `linux-host/src/runtime/thread/`.
   - Setiap `ThreadContext` (main thread, thread guest `CreateThread`, thread `PosixThreadSpawner`, serta konteks sementara callback async di `wayland-runner` seperti `winhttp`) menerima alamat `peb_addr` bersama dengan `owns_peb = false`, sehingga `gs:[0x60]` di semua thread selalu menunjuk `PEB` yang persis sama.
   - `PEB` menginisialisasi `FastPebLock` / `LoaderLock` (`+0x38` / `+0xA0`) ke struct `RTL_CRITICAL_SECTION` yang valid, `ProcessHeap` (`+0x30`), `ImageBaseAddress` (`+0x10`), `NumberOfProcessors` (`+0xB8` = jumlah CPU host aktual atau minimal `1`), `OSMajorVersion=10`, `OSMinorVersion=0`, `OSBuildNumber=19045`, `OSPlatformId=2`, dan `SessionId=1` (`+0x2C0`).

2. **`PEB->ProcessParameters` Lengkap & Ter-normalisasi (`RTL_USER_PROCESS_PARAMETERS`):**
   - Struct `#[repr(C)]` fixed-width dengan compile-time assertion `offset_of!`:
     - `+0x00` `MaximumLength`, `+0x04` `Length`, `+0x08` `Flags = 0x1` (`PROCESS_PARAMS_FLAG_NORMALIZED`), `+0x0C` `DebugFlags = 0`
     - `+0x20` `StandardInput`, `+0x28` `StandardOutput`, `+0x30` `StandardError` (sesuai `STARTUPINFOW` atau handle stdio default)
     - `+0x38` `CurrentDirectory.DosPath` (`UNICODE_STRING` ber-buffer UTF-16 `MAX_PATH` mutable yang ikut diperbarui saat `SetCurrentDirectoryW`) + `+0x48` `CurrentDirectory.Handle`
     - `+0x50` `DllPath` (`UNICODE_STRING`)
     - `+0x60` `ImagePathName` (`UNICODE_STRING`, path DOS Windows mis. `D:\ZenlessZoneZero.exe`)
     - `+0x70` `CommandLine` (`UNICODE_STRING`, `argv[0]` path DOS Windows ber-tanda kutip + argumen guest)
     - `+0x80` `Environment` (pointer ke blok environment UTF-16LE berakhiran double-NUL) + `+0x3F0` `EnvironmentSize`
     - `+0xB0` `WindowTitle` (`UNICODE_STRING`, default `ImagePathName` atau `STARTUPINFOW.lpTitle`)
     - `+0xC0` `DesktopInfo` (`"WinSta0\\Default"`)
   - **Perbaikan `CommandLine` Launcher:** Pada `wayland-runner/src/main.rs` dan `executable-runner/src/main.rs`, ketika membentuk `guest_command_line` dari `guest_args` CLI, `argv[0]` wajib selalu memakai **path DOS Windows** hasil `host_path_to_windows_path`, tidak pernah memakai path Linux mentah.

3. **`PEB->Ldr` Dinamis (`PEB_LDR_DATA` + `LDR_DATA_TABLE_ENTRY` Penuh `0x138` Byte):**
   - Mengalokasikan node `LDR_DATA_TABLE_ENTRY` berukuran `0x138` byte (ABI Windows 10 x64) lengkap dengan compile-time assertion untuk `InLoadOrderLinks` (`+0x00`), `InMemoryOrderLinks` (`+0x10`), `InInitializationOrderLinks` (`+0x20`), `DllBase` (`+0x30`), `EntryPoint` (`+0x38`), `SizeOfImage` (`+0x40`), `FullDllName` (`+0x48`), `BaseDllName` (`+0x58`), `Flags` (`+0x68`), `LoadCount` (`+0x6C`), `TlsIndex` (`+0x6E`), `HashLinks` (`+0x70`), `TimeDateStamp` (`+0x80`), dan `BaseNameHashValue` (`+0xF8`).
   - Mutasi dilindungi `FutexLock` di dalam `ProcessPeb` (`LdrListManager`). Alamat node yang sudah terpasang tidak pernah direlokasi saat bertambah (memakai slab/bump-page terchunk agar pembaca yang menyusuri circular list tidak pernah menemui pointer basi).
   - **Semantik ketat urutan list Windows/Wine:**
     - `InLoadOrderModuleList` & `InMemoryOrderModuleList`: pada saat startup **hanya** diisi `.exe` utama, `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, serta DLL yang benar-benar di-import secara statis oleh `.exe` (persis Windows/Wine — tidak mengisi 65 DLL sistem yang belum dimuat). Pemanggilan `LoadLibrary*` dinamis menambahkan entri baru secara otomatis.
     - `InInitializationOrderModuleList`: **mengecualikan `.exe` utama**; urutan dimulai dari `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, diikuti DLL lain sesuai urutan attach.
     - `SizeOfImage` selalu bernilai `SizeOfImage` aktual dari optional header PE (tidak pernah hardcoded `0x4000`); `EntryPoint` bernilai VA entry point aktual untuk PE termuat.
   - `LoadLibrary*` / resolusi impor statis menambahkan node baru; `FreeLibrary` melepas tautan node saat reference count mencapai nol.

4. **Introspeksi Modul Terpadu (Builtin + PE Disk):**
   - Memperluas `BuiltinModuleEntry` / `ModuleLoader` untuk menyimpan `image_size: u32`, `entry_point: u64`, dan path Windows kanonis (`C:\windows\system32\<nama>`) milik tiap builtin.
   - Memperbarui `GetModuleFileNameA/W`, `K32GetModuleFileNameExA/W`, `GetModuleHandleExA/W(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)`, `K32GetModuleInformation`, `RtlPcToFileHeader`, dan `Module32FirstW`/`Module32NextW` agar mencari lintas **keduanya**: `modules` disk maupun `builtins`.
   - Memperbarui `LoadLibraryExA/W` agar mematuhi flag `LOAD_LIBRARY_AS_DATAFILE` / `LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE` / `LOAD_LIBRARY_AS_IMAGE_RESOURCE` (pemetaan file RO tanpa impor/`DllMain` dengan handle bertanda sesuai Windows), `DONT_RESOLVE_DLL_REFERENCES`, dan flag `LOAD_LIBRARY_SEARCH_*`.
   - Mengimplementasikan `SearchPathW` secara bersih pada direktori exe, current directory, `C:\windows\system32`, `C:\windows`, dan `PATH`.

---

### Pilar 2 — Lapisan Builtin PE64 Berbasis Disk, Ekspor Sumber Tunggal & Tata Letak Prefix

1. **Sumber Kebenaran Tunggal (*Single Source of Truth*) & Resolusi Alamat In-Image:**
   - Menghilangkan keterpisahan antara `SymbolRegistry` dan resolver per-DLL yang sebelumnya membuat `ntdll.dll` hanya mengekspor 20/47 simbol dan `ws2_32.dll` kehilangan 35 ekspor bernama.
   - Setiap builtin ber-citra PE64 sintetis mengekspos satu tabel ekspor otoritatif berisi **seluruh** simbol bernama maupun ordinal yang diimplementasikan (sekaligus melayani `GetProcAddress`, penambalan IAT, dan pembangkitan `IMAGE_EXPORT_DIRECTORY` PE64).
   - **Resolusi VA stub `.text` di dalam citra PE64** *(keputusan teknis saya)*: Untuk builtin PE64 sintetis, `ModuleLoader::get_proc_address_inner` dan penambalan IAT mengembalikan **VA stub `.text` di dalam citra PE64 guest-VA** (BUKAN pointer mentah fungsi Rust host di `0x5555...` / `0x40xxxx`). Dengan ini, alamat dari `GetProcAddress` persis cocok dengan parsing manual tabel ekspor PE, `GetModuleHandleEx(FROM_ADDRESS)` dan `RtlPcToFileHeader` berhasil pada pointer hasil resolusi, serta pemeriksa integritas anti-cheat yang membaca byte `GetProcAddress(ntdll, ...)` melihat prolog syscall Win10 x64 asli, bukan kode host. Fungsi Win32/RTL jalur panas memakai lompatan tidak langsung `.hdisp` (nol overhead `SIGSYS`); hanya `ntdll!Nt*/Zw*` ber-SSN yang melewati `syscall` → SUD.
   - Menambahkan unit test paritas 100%: setiap simbol pada tabel ekspor tiap DLL inti pasti ter-resolve oleh resolvernya, dan seluruh pasangan `Nt*`/`Zw*` di `ntdll.dll` serta pasangan nama+ordinal BSD di `ws2_32.dll` hadir di direktori ekspor PE64.

2. **Pembangun Citra PE64 Disk + Memori Koheren (`pe_export_image`) & Promosi Malas (*Lazy*) Builtin Non-Inti:**
   - Memisahkan pembangkitan byte PE64 murni (dapat diuji Miri di `windows-runtime` atau `linux-host`, `SectionAlignment == FileAlignment == 0x1000` sehingga RVA == file offset) dari pemetaan `mmap` + proteksi W^X di memori.
   - **Kesamaan `.text` bit-per-bit antara disk dan memori** *(keputusan teknis saya)*:
     - Tata letak: Header (`0x0000`, RO) | `.edata` (`0x1000`, RO) | `.text` (`text_rva`, RX) | `.hdisp` (`disp_rva`, RW saat load lalu RO — array `u64` pointer fungsi host).
     - Untuk ekspor `ntdll.dll` `Nt*`/`Zw*` ber-SSN (termasuk 5 syscall key registry `NtCreateKey`/`NtDeleteKey`/`NtEnumerateKey`/`NtQueryKey`/`NtSetValueKey`): memancarkan stub syscall Windows 10 22H2 x64 eksak (`4C 8B D1 B8 <ssn_le32> F6 04 25 08 03 FE 7F 01 75 03 0F 05 C3 CD 2E C3`, 24 byte, dipad ke 32 byte).
     - Untuk ekspor `Rtl*` pada `ntdll.dll` dan seluruh ekspor pada DLL lain (`kernel32`, `kernelbase`, `user32`, `ws2_32`, `advapi32`, `wintrust`, `crypt32`, dll.): memancarkan lompatan tidak langsung RIP-relative `FF 25 <disp32>` (`6` byte, dipad ke `8` byte) menuju `.hdisp[idx]` (bernilai nol di disk dan diisi alamat `extern "win64"` host saat dimuat, persis IAT Windows). Hasilnya: `.text` **100% identik antara disk dan memori**, nol kebocoran alamat host absolut di `.text`, dan nol overhead `SIGSYS` di jalur Win32 panas.
   - Memperbaiki `dwrite_module_handle()` (`dwrite/mod.rs`) agar menulis `SectionAlignment = 0x1000` dan `FileAlignment = 0x200` yang valid sehingga lulus `PortableExecutable::parse`.
   - Mendaftarkan `kernelbase.dll` secara eksplisit sebagai handle modul inti `OverrideDisk` terpisah (berbagi implementasi dengan `kernel32.dll`), serta mendaftarkan `ucrtbase.dll` secara eksplisit sebagai builtin `OverrideDisk` (berbagi resolver UCRT/MSVCRT yang sudah ada) agar `ucrtbase.dll` di disk tidak pernah termuat dengan tabel `.hdisp` kosong.
   - **Batas untuk ~54 builtin sisanya (Promosi Malas Saat Dimuat)** *(keputusan teknis saya)*: Alih-alih mematerialisasi 65 file sekaligus saat startup atau membiarkan builtin non-inti tetap memakai stub `.rodata` host, setiap builtin non-inti (`shell32`, `ole32`, `bcrypt`, `winhttp`, `vulkan-1`, `dwrite`, dll.) dipromosikan **secara malas saat pertama kali di-import atau `LoadLibrary*`** menjadi citra PE64 export guest-VA dan ditulis secara atomik ke `drive_c/windows/system32/<nama>` pada mode `ThinPrefix`. **Invarian:** 100% modul yang pernah masuk ke `PEB->Ldr` memiliki citra PE64 guest-VA ber-tabel ekspor lengkap sekaligus file disk identik di `ThinPrefix`.

3. **Tata Letak Disk `ThinPrefix` Standar (`FlatLegacy` Tidak Berubah):**
   - `PrefixMode::FlatLegacy` tetap murni nol efek samping disk (menjaga seluruh E2E test M1/M2 tetap hijau).
   - `PrefixMode::ThinPrefix` menginisialisasi:
     - Direktori: `drive_c/windows/{system32,syswow64,Temp,Fonts}`, `drive_c/windows/system32/catroot/{127d0a1d-4ef2-11d1-8608-00c04fc295ee}`, `drive_c/users/player/AppData/{Local,LocalLow,Roaming}`, dan satu folder terpadu `drive_c/dxvk_cache` (menghapus bug pembuatan ganda `<prefix>/dxvk_cache`).
     - **DLL inti PE64 eager di disk** *(keputusan teknis saya)* yang ditulis atomik ke `drive_c/windows/system32/` (dengan file stamp versi/konfigurasi agar launch hangat bebas penulisan ulang):
       - Selalu tersedia di `linux-host` (9 DLL): `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `advapi32.dll`, `ws2_32.dll`, `wintrust.dll`, `crypt32.dll`, `msvcrt.dll`, `ucrtbase.dll`.
       - Ditambahkan ketika didaftarkan oleh `wayland-runner` (+2 DLL, total 11 DLL inti): `user32.dll`, `gdi32.dll`.
       - ~54 builtin lainnya: dimaterialisasi malas saat pertama kali dimuat (lihat §5 Pilar 2.2).
     - **12 Alias Font UI Windows** di `drive_c/windows/Fonts/`: symlink non-destruktif untuk `arial.ttf`, `arialbd.ttf`, `segoeui.ttf`, `segoeuib.ttf`, `micross.ttf`, `verdana.ttf`, `verdanab.ttf`, `times.ttf`, `georgia.ttf`, `cour.ttf`, `courbd.ttf`, `lucon.ttf` menuju font TrueType host Liberation/Noto/DejaVu (berdampingan dengan sinkronisasi font host yang sudah ada), mencegah crash font-fallback CEF/WebView2.
     - **Penempatan `steam.exe`:** Saat `--use-steam-shim` aktif (Pilar 4), menyalin/memverifikasi biner clean-room `steam.exe` ke `drive_c/windows/system32/steam.exe` (TIDAK pernah distempel penanda builtin Wine).

4. **Flag Eksperimen Opt-In Terisolasi (`--compat-builtin-dos-stub` / `COMPAT_BUILTIN_DOS_STUB=1`):**
   - **Default: `false`** (header PE Windows murni: `e_lfanew = 0x78` dengan pesan DOS stub standar, nol string Wine).
   - **Saat aktif (`true`):** Menstempel `b"Wine builtin DLL\0"` (dipad 32 byte pada offset `0x40..0x60`, `e_lfanew = 0x78`) secara identik pada **keduanya**: file disk `drive_c/windows/system32/ntdll.dll` (serta DLL builtin sintetis inti lainnya, tidak pernah `steam.exe`) dan citra yang dipetakan di memori.
   - Didukung seragam pada `wayland-runner` dan `executable-runner` (termasuk teks `USAGE`), serta masuk ke kunci stamp prefix agar pergantian nilai flag otomatis memperbarui `system32/ntdll.dll` di disk.
   - Diisolasi bersih supaya jika uji langsung membuktikan tidak berpengaruh, flag ini dapat dihapus bersih tanpa efek samping.

---

### Pilar 3 — Intersepsi Direct-Syscall Universal (`PR_SET_SYSCALL_USER_DISPATCH`) & Kelengkapan NT API

1. **Partisi Ruang Alamat Virtual (VA) Guest:**
   - Mencadangkan arena VA guest khusus **`[0x0000_0001_0000_0000, 0x0000_4FFF_FFFF_0000)`** (80 TiB: mutlak di atas `win64-runner` statis non-PIE pada `0x400000` dan mutlak di bawah `win64-wayland-runner` PIE pada `0x5555...`, `libc`, Vulkan, Wayland, OpenSSL, PipeWire, dan vDSO pada `0x7f...`).
   - Seluruh pemetaan PE `.exe`/`.dll` guest (`ModuleLoader`), citra PE64 export sintetis (`pe_export_image`), dan alokasi `VirtualAlloc` (bila `lpAddress == NULL` atau di luar zona guest) dialokasikan di dalam arena VA guest ini melalui hint-stepping selaras 64 KiB yang dicatat `VirtualMemoryTracker`.
   - Untuk section PE guest yang secara eksplisit memiliki flag `IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE` di header PE, mempertahankan izin `PROT_READ | PROT_WRITE | PROT_EXEC` (sesuai perilaku Windows/Wine untuk modul ter-pack/self-modifying, bukan melucuti `PROT_WRITE`).

2. **Mekanisme `PR_SET_SYSCALL_USER_DISPATCH` (SUD):**
   - Menyimpan byte selector per-thread `syscall_dispatch: u8` di dalam `HostTebPage` (nilai awal `SYSCALL_DISPATCH_FILTER_BLOCK = 1`).
   - Pada setiap thread (`main` + setiap thread guest baru tepat setelah `install_gs()`):
     - Mendeteksi alamat kode host sendiri (`(&sigsys_handler as *const ()).addr()`).
     - **Host PIE (`wayland-runner`, alamat `>= 0x5000_0000_0000`):** Memanggil `prctl(PR_SET_SYSCALL_USER_DISPATCH=59, PR_SYS_DISPATCH_ON=1, 0x5000_0000_0000, 0x2FFF_FFFF_F000, &teb.syscall_dispatch)`. Seluruh syscall host Rust/glibc/Vulkan/Wayland/OpenSSL/vDSO berjalan native tanpa overhead; setiap `syscall` dari `.exe`, SEMUA `.dll`, stub `ntdll.dll`, atau buffer `VirtualAlloc` (`< 0x5000_0000_0000`) terperangkap ke `SIGSYS` (`si_code == SYS_USER_DISPATCH = 2`).
     - **Host statis non-PIE (`executable-runner`, alamat `< 0x1_0000_0000`):** Rentang pengecualian `[0x0, 0x1_0000_0000)` sementara PE guest & `VirtualAlloc` menempati `[0x1_0000_0000, 0x5000_0000_0000)`.
     - **Fallback kernel lama:** Bila `prctl(59, ...)` mengembalikan `EINVAL`/`ENOSYS` (kernel `< 5.11`), jatuh secara bersih ke `seccomp-bpf` yang mencakup seluruh arena VA guest `[0x1_0000_0000, 0x5000_0000_0000)`.
   - Di dalam `sigsys_handler`:
     - Segera menyetel `teb.syscall_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW (0)` sebelum masuk ke dispatch NT Rust (mencegah `SIGSYS` rekursif pada jalur tak terduga), lalu memulihkan `SYSCALL_DISPATCH_FILTER_BLOCK (1)` tepat sebelum kembali ke guest lewat `rt_sigreturn`.
     - Mempertahankan penanganan `TRAP_TRACE` (membersihkan `RFLAGS.TF` pada `SIGTRAP` dengan `si_code == 2`) di `crash_handler.rs` (diambil bersih dari pembelajaran `.worktrees/zzz-dx11-login`).
   - **Tabel Dispatch SSN Windows 10 22H2 (Build 19045, ~35 syscall NT inti):**
     - `0x00` `NtAccessCheck` (stub status aman minimal) / `0x04` `NtWaitForSingleObject` / `0x0D` `NtSetInformationThread` / `0x0F` `NtClose` / `0x10` `NtQueryObject` / `0x12` `NtOpenKey` / `0x16` `NtQueryKey` / `0x17` `NtQueryValueKey` / `0x18` `NtAllocateVirtualMemory` / `0x19` `NtQueryInformationProcess` / `0x1C` `NtSetInformationProcess` / `0x1D` `NtCreateKey` / `0x1E` `NtFreeVirtualMemory` / `0x23` `NtQueryVirtualMemory` / `0x25` `NtQueryInformationThread` / `0x26` `NtOpenProcess` / `0x28` `NtMapViewOfSection` / `0x2A` `NtUnmapViewOfSection` / `0x2C` `NtTerminateProcess` / `0x32` `NtEnumerateKey` / `0x33` `NtOpenFile` / `0x34` `NtDelayExecution` / `0x36` `NtQuerySystemInformation` / `0x37` `NtOpenSection` / `0x3A` `NtWriteVirtualMemory` / `0x3D` `NtQueryAttributesFile` / `0x3F` `NtReadVirtualMemory` / `0x43` `NtContinue` / `0x4A` `NtCreateSection` / `0x50` `NtProtectVirtualMemory` / `0x51` `NtQuerySection` / `0x55` `NtCreateFile` / `0x60` `NtSetValueKey` / `0xC0` `NtDeleteKey` / `0x116` `NtOpenKeyEx` / `0x16B` `NtRaiseHardError` (SSN tak dikenal mencatat `[NT-SYSCALL-MISS] ssn=0x... rip=0x...` ke stderr dan mengembalikan `STATUS_NOT_IMPLEMENTED`).

3. **Kelengkapan Kontrak NT API (`crates/linux-host/src/win32/ntdll/`):**
   - **Pasangan penuh `Nt*` + `Zw*`** pada seluruh ekspor layanan sistem NT (baik di resolver maupun di tabel ekspor PE64).
   - **NT Registry Terpadu (`NtOpenKey`, `NtOpenKeyEx`, `NtCreateKey`, `NtDeleteKey`, `NtQueryKey`, `NtEnumerateKey`, `NtQueryValueKey`, `NtSetValueKey`)** *(keputusan pengguna: 2A)*:
     - Menyatukan handle `HKEY` registry ke dalam `HandleTable` sehingga `NtClose`, `CloseHandle`, dan `RegCloseKey` saling beroperasi bersih.
     - Menerjemahkan path objek NT registry (`\Registry\Machine\...` → `HKLM`, `\Registry\User\...` → `HKCU`) ke `advapi32::registry_store`, serta mengimplementasikan layout ABI `KEY_VALUE_BASIC_INFORMATION`, `KEY_VALUE_FULL_INFORMATION`, `KEY_VALUE_PARTIAL_INFORMATION`, dan `KEY_BASIC_INFORMATION` (memperbarui asersi lama di `advapi32/tests_dxvk.rs` dari error stub ke perilaku registry nyata).
   - **`NtQueryObject` (`0`, `1`, `2`)** *(keputusan pengguna: 2A)*:
     - Mengimplementasikan `ObjectBasicInformation` (`0`), `ObjectNameInformation` (`1`, mengembalikan `\??\...` untuk handle file/section dan `\Registry\...` untuk handle key), serta `ObjectTypeInformation` (`2`, mengembalikan `"File"`, `"Section"`, `"Key"`, `"Process"`, `"Thread"`, `"Event"`, `"Mutant"`, `"Semaphore"`).
   - **`NtReadVirtualMemory` & `NtWriteVirtualMemory`** *(keputusan pengguna: 2A)*:
     - Mendukung **proses sendiri** (`GetCurrentProcess()` / PID sendiri) dengan validasi rentang baca/tulis aman; mengembalikan `STATUS_ACCESS_DENIED` untuk PID remote (karena `kernel.yama.ptrace_scope = 1` menolak `process_vm_readv` anak→induk; RPC baca-memori lintas-proses via `ipc_peer_server` ditunda kecuali trace langsung membuktikan dibutuhkan).
   - **`NtQueryInformationProcess`:**
     - Class `0` (`ProcessBasicInformation`, 48B): `ExitStatus`, `PebBaseAddress` (PEB bersama untuk proses aktif), `AffinityMask`, `BasePriority`, `UniqueProcessId`, `InheritedFromUniqueProcessId` (PID induk nyata dari Pilar 4).
     - Class `7` (`ProcessDebugPort` = `0`), `26` (`ProcessWow64Information` = `0`), `30` (`ProcessDebugObjectHandle` = `STATUS_PORT_NOT_SET`), `31` (`ProcessDebugFlags` = `1`), `34` (`ProcessExecuteFlags`), `36` (`ProcessCookie`).
     - Class `27` (`ProcessImageFileName`): `UNICODE_STRING` `\??\D:\...` (mendukung proses saat ini maupun handle proses remote dari Pilar 4).
     - Class `43` (`ProcessImageFileNameWin32`): `UNICODE_STRING` `D:\...` (mendukung proses saat ini dan remote).
     - Class tak dikenal mengembalikan `STATUS_INVALID_INFO_CLASS` (`0xC000_0003`) — memperbaiki bug sebelumnya yang mengembalikan `STATUS_INFO_LENGTH_MISMATCH`.
   - **`NtQuerySystemInformation`:**
     - Class `0` (`SystemBasicInformation`, 64B, kapasitas RAM/CPU aktual dari host).
     - Class `1` (`SystemProcessorInformation`), `2` (`SystemPerformanceInformation`), `3` (`SystemTimeOfDayInformation`).
     - Class `5` (`SystemProcessInformation`): mengambil data dari direktori proses aktif Pilar 4 (`<ipc_root>/proc/`).
     - Class `11` (`SystemModuleInformation`): daftar modul kernel minimal (`\SystemRoot\system32\ntoskrnl.exe`, `hal.dll`) sesuai kontrak Wine.
     - Class `35` (`SystemKernelDebuggerInformation`: `Enabled=0, NotPresent=1`) & `149` (`SystemKernelDebuggerInformationEx`).
     - **Class `76` (`SystemFirmwareTableInformation`)**: implementasi penuh `RSMB` (`0x52534D42`) `Enumerate` (mengembalikan table ID `0`) dan `Get` (membangun dan meng-cache tabel SMBIOS 3.0 valid dari `/sys/class/dmi/id/*` + `/etc/machine-id` / `/var/lib/dbus/machine-id` Linux, dengan fallback generik aman bila tak terbaca — tanpa string `"Wine"`).
     - Class `103` (`SystemCodeIntegrityInformation`: `Length=8, CodeIntegrityOptions=1`).
   - **`NtQueryInformationThread` & `NtSetInformationThread`:**
     - Menyimpan `dbg_hidden: AtomicBool` dan `win32_start_address: u64` langsung di `ThreadControlBlock` (menggantikan array statis 64 slot yang bocor).
     - Class `0` (`ThreadBasicInformation`): `TebBaseAddress`, `ClientId` (`pid`, `tid`), dan `ExitStatus` nyata.
     - Class `9` (`ThreadQuerySetWin32StartAddress`): alamat VA entry thread nyata.
     - Class `17` (`ThreadHideFromDebugger`): validasi panjang ketat (`query: len == 1`, `set: len == 0`) serta validasi handle thread (pseudo-handle `-2` atau handle thread valid di `HandleTable`).
   - **`NtOpenFile`, `NtCreateFile`, `NtCreateSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`, `NtQueryVirtualMemory(2)`:**
     - Menghubungkan `NtOpenFile`/`NtCreateFile` ke `HostFilesystem` (memotong prefiks path NT `\??\`), `NtCreateSection`/`NtMapViewOfSection` ke `HandleEntry::FileMapping` (mendukung `SEC_IMAGE` dan section data), serta `NtQueryVirtualMemory` class `2` (`MemoryMappedFilenameInformation`) untuk mengembalikan `\??\C:\...` bagi modul termuat maupun builtin.
   - **`NtRaiseHardError`:** Mencatat parameter `UNICODE_STRING` pesan/judul ke `stderr` (`[HARDERR]`) lalu mengembalikan `STATUS_SUCCESS`.

---

### Pilar 4 — Pohon Proses Nyata Terpadu (`<ipc_root>/proc/`) & Peluncuran Native `--use-steam-shim`

1. **Registri Direktori Lintas-Proses (`<ipc_root>/proc/<pid>.meta`):**
   - Tanpa daemon: memanfaatkan `<ipc_root>` yang sudah dipakai bersama lintas proses induk dan anak (`WIN64_IPC_ROOT`).
   - Saat inisialisasi proses, menulis `<ipc_root>/proc/<pid>.meta` secara atomik (rekaman tetap berisi `pid`, `ppid`, `session_id`, `creation_time_100ns`, `windows_image_path` UTF-8) dan mendaftarkan pembersihan saat exit (`unlink` saat keluar normal).
   - Saat mengenumerasi atau mengkueri PID remote:
     - Memindai `<ipc_root>/proc/*.meta` dan memeriksa proses masih hidup lewat `kill(pid, 0) == 0` (menyaring entri mati/basi secara bersih).
     - `NtQuerySystemInformation(5)` (`SystemProcessInformation`) dan `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` memancarkan setiap proses aktif di pohon dengan `pid`, `ppid`, dan basename `exe_name` nyata.
     - `OpenProcess(pid)` mengembalikan `HandleEntry::RemoteProcess(pid)` untuk setiap PID aktif di `<ipc_root>/proc/`.
     - `QueryFullProcessImageNameA/W`, `K32GetModuleFileNameExA/W`, dan `NtQueryInformationProcess(0/27/43)` pada handle remote membaca `<ipc_root>/proc/<pid>.meta` dan mengembalikan path image Windows target yang sebenarnya (mis. `C:\windows\system32\steam.exe`) — memperbaiki bug sebelumnya yang mengembalikan path proses pemanggil sendiri.
     - Mengimplementasikan `Module32FirstW`/`Module32NextW` (`modules` + `builtins` proses aktif) serta `Thread32First`/`Thread32Next` (thread aktif `ThreadManager`).
   - `PosixProcessSpawner` meneruskan `WIN64_PARENT_PID=<current_pid>` ke setiap proses anak sehingga `ppid` akurat dari `steam.exe` → game → subproses pembantu.

2. **Integrasi Launcher Native `--use-steam-shim` (Pilihan Pengguna #1):**
   - Shim clean-room `tools/steam-shim/` (`#![no_std]` `#![no_main]` PE64 `steam.exe`, ~2,5 KiB, dibangun lewat `tools/steam-shim/build.sh` dengan `rustc --target x86_64-pc-windows-msvc` + `llvm-dlltool` + `lld-link`, nol signature Wine, nol Steam IPC).
   - Menambahkan opsi CLI/env generik di `wayland-runner`:
     - `--use-steam-shim` / `WIN64_USE_STEAM_SHIM=1` (opt-in, default OFF; **tidak pernah** diteruskan ke proses anak).
     - `--steam-shim-path=<path>` / `WIN64_STEAM_SHIM_PATH` (override opsional; urutan pencarian default: `<dir_exe_runner>/steam.exe` → `<prefix>/drive_c/windows/system32/steam.exe` → `tools/steam-shim/build/steam.exe` di workspace).
   - Alur peluncuran saat `--use-steam-shim` aktif:
     1. Mewajibkan `ThinPrefix` (`--prefix` / `WIN64_PREFIX`); menyalin/memverifikasi biner shim ke `<prefix>/drive_c/windows/system32/steam.exe`.
     2. Memetakan folder game target ke `D:` (atau huruf drive terkonfigurasi) seperti biasa agar game memiliki path DOS non-`Z:` valid (`D:\ZenlessZoneZero.exe`).
     3. Menjalankan `<prefix>/drive_c/windows/system32/steam.exe` sebagai executable awal dengan `guest_command_line` = `"C:\windows\system32\steam.exe" "D:\<Game>.exe" <guest_args...>` dan direktori kerja = folder game (`D:\`).
     4. `steam.exe` memanggil `CreateProcessW` untuk `"D:\<Game>.exe" <guest_args...>` (mewariskan handle & cwd), menunggu lewat `WaitForSingleObject`, lalu meneruskan exit code anak.
   - Memperbaiki `CreateProcessW` agar mematuhi `lpCurrentDirectory`, `STARTF_USESTDHANDLES`, dan `lpEnvironment` bila diberikan.
   - Mempertahankan `--emulate-parent-process=<nama>` murni sebagai fallback legacy (diperbaiki agar tidak diteruskan ke proses anak dan memetakan path ke `C:\windows\system32\<nama>`).

---

### Pilar 5 — Kontrak Jaringan `ws2_32.dll` Kelas Wine

1. **Resolusi Ganda Lengkap (Nama + Ordinal):**
   - Me-resolve seluruh 35+ fungsi klasik Winsock2 (`accept`, `bind`, `closesocket`, `connect`, `getpeername`, `getsockname`, `getsockopt`, `htonl`, `htons`, `ioctlsocket`, `inet_addr`, `inet_ntoa`, `listen`, `ntohl`, `ntohs`, `recv`, `recvfrom`, `select`, `send`, `sendto`, `setsockopt`, `shutdown`, `socket`, `gethostbyaddr`, `gethostbyname`, `getprotobyname`, `getservbyname`, `getservbyport`, `gethostname`, `WSAGetLastError`, `WSASetLastError`, `WSAStartup`, `WSACleanup`, `__WSAFDIsSet`, plus `WSAConnect`) pada **KEDUANYA**: `SymbolLookup::Name` maupun `SymbolLookup::Ordinal`, dan memasukkan semuanya ke tabel ekspor PE64 `ws2_32.dll`.

2. **Blocking I/O Berbasis `poll`, `WSAETIMEDOUT` Eksak, dan Pembatalan `closesocket`:**
   - Menyetel semua fd socket Linux secara internal sebagai `SOCK_NONBLOCK | SOCK_CLOEXEC`, sambil melacak status logis WinSock pada `SocketMeta`:
     - `nonblocking: bool` (default `false`; diubah oleh `ioctlsocket(FIONBIO)` dan otomatis `true` saat `WSAEventSelect`)
     - `rcvtimeo_ms: u32` (default `0` = tak terbatas)
     - `sndtimeo_ms: u32` (default `0` = tak terbatas)
     - `closed: Arc<AtomicBool>` + `cancel_fd: FileDescriptor` per socket (`eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC)`)
   - **`recv`/`recvfrom`/`send`/`sendto`/`connect`/`accept` pada mode blocking:**
     - Mencoba syscall non-blocking lebih dulu; saat `EAGAIN`/`EINPROGRESS`, menunggu lewat `sys_poll([sock_fd, cancel_fd], sisa_ms)` memakai batas waktu monotonic clock bila `rcvtimeo_ms`/`sndtimeo_ms > 0`.
     - Bila batas waktu habis: setel `WSASetLastError(WSAETIMEDOUT = 10060)` dan kembalikan `SOCKET_ERROR` (TIDAK PERNAH `WSAEWOULDBLOCK`!).
     - Bila `closesocket()` dipanggil dari thread lain: `closesocket()` menyetel `closed = true`, menulis `1` ke `cancel_fd`, memanggil `shutdown(SHUT_RDWR)` + `close(fd)` — langsung membangunkan thread yang sedang terblok di `recv`/`send`/`connect` dengan `WSAEINTR`/`WSAECONNABORTED` alih-alih menggantung selamanya.
   - **Mode non-blocking:** Syscall non-blocking langsung mengembalikan `WSAEWOULDBLOCK (10035)` saat `EAGAIN`/`EINPROGRESS`.

3. **Translasi Sockopt, Flag, Scatter/Gather Overlapped & DNS Multi-IP:**
   - `ws2_setsockopt` / `ws2_getsockopt`:
     - `SOL_SOCKET` (`0xFFFF`) `SO_RCVTIMEO (0x1006)` / `SO_SNDTIMEO (0x1005)`: menyimpan dan membaca balik `u32` milidetik di `SocketMeta` (baik `set` maupun `get` bekerja dengan DWORD 4 byte).
     - Memetakan `SOL_SOCKET` (`SO_REUSEADDR`, `SO_KEEPALIVE`, `SO_BROADCAST`, `SO_SNDBUF`, `SO_RCVBUF`, `SO_ERROR`, `SO_TYPE`, `SO_LINGER`, `SO_DONTLINGER`), `IPPROTO_TCP (6)` (`TCP_NODELAY`, `TCP_KEEPIDLE`, `TCP_KEEPCNT`, `TCP_KEEPINTVL`), `IPPROTO_IP (0)` (`IP_TTL`, `IP_TOS`), dan `IPPROTO_IPV6 (41)` (`IPV6_V6ONLY` `27` → Linux `26`).
   - Menerjemahkan flag `MSG_*` Windows pada `recv`/`recvfrom`/`send`/`sendto`: `MSG_OOB (0x1)` → `0x1`, `MSG_PEEK (0x2)` → `0x2`, `MSG_DONTROUTE (0x4)` → `0x4`, `MSG_WAITALL (0x8)` → Linux `0x100` (dan menyaring bit tak dikenal).
   - `WSASend`/`WSARecv`/`WSASendTo`/`WSARecvFrom` dengan `OVERLAPPED`: mendukung array scatter/gather `WSABUF` dengan `count > 1` (iterasi atau `sendmsg`/`recvmsg` `iovec`), tidak hanya `bufs[0]`.
   - `ws2_getaddrinfo`: mematuhi `hints` (`ai_family`, `ai_socktype`, `ai_protocol`) dan mengembalikan rantai penuh `ai_next` berisi seluruh alamat IPv4/IPv6 dari `GLIBC_DNS_RESOLVER`.
   - Menambahkan instrumentasi `trace_named_call` pada operasi inti `ws2_32` agar `--trace-module=ws2_32` langsung menampakkan titik stall.
   - **Aturan Skip Proses Sistem Patuh AG1 & Penerusan Satu-Lompatan `--block-first-net-req`** *(keputusan teknis saya)*:
     - Di dalam `crates/linux-host`, tidak pernah melakukan hardcode `"steam.exe"` atau nama executable apa pun (`AGENTS.md` §10 / AG1). Sebaliknya, `BLOCK_FIRST_REQ` dan `STUB_WINTRUST` melewati setiap proses yang `PEB->ProcessParameters->ImagePathName`-nya berada di bawah **`C:\windows\system32\`** (case-insensitive ASCII), sehingga secara generik mengecualikan seluruh shim/utilitas sistem.
     - Saat `wayland-runner` dijalankan dengan `--use-steam-shim` DAN `--block-first-net-req` (atau `BLOCK_FIRST_REQ=1`), proses shim meneruskan `--block-first-net-req` **tepat satu lompatan** ke proses anak langsungnya (game target), dan menghapus `BLOCK_FIRST_REQ` dari environment anak agar cucu proses (mis. browser pembantu) tidak ikut mewarisinya — tetap mempertahankan kontrak non-forwarding bagi proses non-shim.

---

### Pilar 6 — Kontrak Nyata `wintrust.dll` / `crypt32.dll` / `catroot` (+ Paritas Minor SCM)

1. **Alur Default `CryptCATAdmin*` Tanpa Stub (Sesuai Wine saat `STUB_WINTRUST=0`):**
   - `CryptCATAdminAcquireContext` & `CryptCATAdminAcquireContext2`:
     - Selalu berhasil baik saat `STUB_WINTRUST=0` maupun `=1`.
     - Menerima algoritma `NULL` / `SHA1` (20B) / `SHA256` (32B); GUID subsistem default `{127d0a1d-4ef2-11d1-8608-00c04fc295ee}`.
     - Memastikan direktori `C:\windows\system32\catroot` dan `C:\windows\system32\catroot\{<guid>}` ada melalui `HostFilesystem::create_directory`.
     - Mengalokasikan handle konteks `CatAdminContext` terkelola berisi `{ alg, dir_path }`.
   - `CryptCATAdminCalcHashFromFileHandle` & `CryptCATAdminCalcHashFromFileHandle2`:
     - Selalu menghitung digest Authenticode PE asli (menghash header file melewati `OptionalHeader.CheckSum` dan `DataDirectory[SECURITY]`, seluruh section PE sesuai urutan offset file, serta byte ekor non-sertifikat; jatuh ke hash file mentah untuk file non-PE) memakai `CryptoProvider` milik `crypt32` (SHA-1 20B atau SHA-256 32B), dilengkapi fallback SHA-1/SHA-256 pure-Rust `#![no_std]` ringkas di `windows-runtime` saat `CryptoProvider` bernilai `None` (agar `win64-runner` headless dan unit test bekerja identik).
     - Mendukung pola dua panggilan penentuan ukuran buffer (`pbHash == NULL` mengembalikan `pcbHash` yang dibutuhkan dan `TRUE`; buffer terlalu kecil menyetel `ERROR_INSUFFICIENT_BUFFER` dan mengembalikan `FALSE`).
   - `CryptCATAdminEnumCatalogFromHash`:
     - Saat `STUB_WINTRUST=0`: memindai `<catroot_dir>\*.cat` via `HostFilesystem`; jika tidak ada `.cat` cocok (kondisi normal pada prefix bersih), menyetel `ERROR_NOT_FOUND` (`1168`) dan mengembalikan `0` secara bersih.
     - Saat `STUB_WINTRUST=1` (opt-in, melewati proses di bawah `C:\windows\system32\`): mempertahankan semantik patch Wine `0004` (`(HCATINFO)1`, `CryptCATCatalogInfoFromContext` → `TRUE`, `CryptCATAdminReleaseCatalogContext` → `TRUE`).
   - `CryptCATAdminReleaseContext`: melepas `CatAdminContext` terkelola secara bersih.

2. **Kebijakan `WinVerifyTrust` / `WinVerifyTrustEx` & `WTHelper*` Nyata** *(keputusan pengguna: 1A)*:
   - **Baik saat `STUB_WINTRUST=0` maupun `=1`:**
     - Pada `WTD_STATEACTION_VERIFY`: mengalokasikan objek state `CRYPT_PROVIDER_DATA` nyata yang disimpan di `pWVTData->hWVTStateData` (dilepas pada `WTD_STATEACTION_CLOSE`), berisi signer & rantai sertifikat PKCS#7 yang diekstrak dari PE target sehingga `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain`, dan `WTHelperGetProvCertFromChain` selalu mengembalikan pointer valid alih-alih `NULL`.
   - **Saat `STUB_WINTRUST=0`:**
     - `WTD_CHOICE_FILE`: membuka file target (atau memakai `hFile`), mem-parse `SpcIndirectDataContent` dari blob PKCS#7 pada `IMAGE_DIRECTORY_ENTRY_SECURITY` PE, menghitung dan memvalidasi digest Authenticode PE asli (mengembalikan `TRUST_E_NOSIGNATURE` `0x800B_0100` jika tak bertanda tangan, `TRUST_E_BAD_DIGEST` `0x8009_6010` jika rusak/dimodifikasi), serta memvalidasi tanda tangan rantai sertifikat X.509 lewat OpenSSL dengan **kebijakan Authenticode permisif** (mengizinkan sertifikat code-signing historis/kedaluwarsa yang bertimestamp dan root Authenticode Windows non-TLS, sehingga DLL Windows resmi lolos tanpa perlu mem-bundle PEM root CA Microsoft atau verifikasi TSA RFC 3161 penuh saat ini).
     - `WTD_CHOICE_CATALOG`: memverifikasi keberadaan file katalog dan blob PKCS#7 melalui `HostFilesystem` (`TRUST_E_NOSIGNATURE` bila tidak ada).
   - **Saat `STUB_WINTRUST=1`:** Mengembalikan `0` (`ERROR_SUCCESS`) untuk `WinVerifyTrust` (melewati biner sistem di bawah `C:\windows\system32\`) sambil tetap mengisi `hWVTStateData` bila `WTD_STATEACTION_VERIFY` diminta.

3. **Paritas Minor SCM (`advapi32/scm.rs`):**
   - Menambahkan wrapper ANSI tipis (`OpenSCManagerA`, `CreateServiceA`, `OpenServiceA`, `StartServiceA`, `ChangeServiceConfigA`) dan `QueryServiceConfigW` yang mendelegasikan ke `ServiceTable`, dengan tetap mempertahankan `DriverMode::Safe` sebagai default.

---

## 6. Urutan Milestone Tingkat Tinggi & Strategi Verifikasi

*(Tugas rinci per file dan langkah TDD akan disusun di dokumen rencana implementasi setelah desain ini disetujui.)*

1. **Milestone A — Penyiapan Worktree & Lingkungan Proses Terpadu (Pilar 1):** Shared `PEB`, `PEB->ProcessParameters`, `PEB->Ldr` dinamis `0x138` byte, introspeksi modul builtin (`GetModuleFileName*`/`FROM_ADDRESS`/`LoadLibraryEx`/`SearchPathW`), perbaikan `argv[0]` DOS Windows.
2. **Milestone B — Builtin PE64 Berbasis Disk & Tata Letak Prefix (Pilar 2):** Tabel ekspor sumber tunggal, pembangun PE64 disk/memori bit-identik (lompatan RIP-relative `.hdisp` + stub SSN `ntdll` autentik), resolusi `GetProcAddress`/IAT ke VA `.text` in-image, registrasi eksplisit `kernelbase`/`ucrtbase`, promosi malas ~54 builtin non-inti, `ThinPrefix` `system32` + `catroot` + 12 alias font UI + flag terisolasi `--compat-builtin-dos-stub`.
3. **Milestone C — `PR_SET_SYSCALL_USER_DISPATCH` Universal & NT API (Pilar 3):** Arena VA guest `< 0x5000_0000_0000`, SUD per-thread + handler `SIGSYS` + `TRAP_TRACE`, ~35 SSN Win10 22H2, NT Registry terpadu (`NtOpenKey*`/`NtCreateKey`/`NtQueryValueKey`/`NtSetValueKey`/`NtDeleteKey`/`NtEnumerateKey`/`NtQueryKey` via `HandleTable`), `NtQueryObject(0/1/2)`, `NtRead/WriteVirtualMemory` self-process, `NtQueryInformationProcess(0/27/43)`, `NtQuerySystemInformation(1/2/3/11/35/76 RSMB/103)`, `NtQuery/SetInformationThread(0/9/17)`, `NtOpenFile`/`NtCreateSection`/`NtMapViewOfSection`/`NtQueryVirtualMemory(2)`.
4. **Milestone D — Pohon Proses Nyata & `--use-steam-shim` Native (Pilar 4):** `<ipc_root>/proc/<pid>.meta`, `WIN64_PARENT_PID`, `QueryFullProcessImageName*`/`NtQIP` untuk PID remote, `Module32`/`Thread32`, `tools/steam-shim/` clean-room + `--use-steam-shim`.
5. **Milestone E — `ws2_32` Kelas Wine & `wintrust`/`crypt32` Nyata (Pilar 5 & 6):** Resolusi ganda nama+ordinal `ws2_32`, blocking timeout berbasis `poll` (`WSAETIMEDOUT`) + wakeup `closesocket` + sockopt/flags/DNS multi-IP + penerusan satu-lompatan `--block-first-net-req`, `CryptCATAdmin*` nyata + `WinVerifyTrust` + `WTHelper*` + fallback SHA-1/SHA-256 `#![no_std]` + SCM ANSI.
6. **Milestone F — Verifikasi Penuh & Eksperimen Terkontrol ZZZ Langsung:**
   - Gerbang 1: `cargo +nightly miri test -p portable-executable -p windows-runtime`
   - Gerbang 2: `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace` + audit batas ukuran file (`AGENTS.md` §10)
   - Gerbang 3: Uji langsung ZZZ v3.4.0 (`-force-d3d11`) via `--use-steam-shim` pada prefix terisolasi `/tmp/zzz_wine_core_test`, **pertama dengan `COMPAT_BUILTIN_DOS_STUB=0`**, lalu **dengan `COMPAT_BUILTIN_DOS_STUB=1`**, sambil merekam `strace` + `--trace-loader` + `--trace-module=ws2_32` guna memverifikasi secara ilmiah bebas hang jaringan dan cabang keputusan anti-cheat.
   - Gerbang 4: Memastikan integritas prefix HSR `/tmp/hsr_live/user_registry.bin` (SHA-256 tetap persis sama) serta uji regresi bila dikehendaki pengguna.

---

## 7. Ringkasan Keputusan & Bagian yang Diserahkan ke Implementasi

### Diputuskan Langsung oleh Pengguna
- **Arsitektur:** Opsi B (*Arsitektur Inti Kontrak Wine*).
- **Workspace:** Worktree git baru di-branch dari `main` (`bc998c1`), mempertahankan `.worktrees/zzz-dx11-login` utuh sebagai bahan pembelajaran.
- **Konfigurasi launcher:** Murni CLI/env + `--use-steam-shim` (tanpa parser profil JSON).
- **Kebijakan anti-cheat:** Nol modifikasi/hooking pada `mhypbase.dll` maupun biner game; penanda DOS stub Wine (`--compat-builtin-dos-stub`) diisolasi ketat sebagai flag eksperimen opt-in (default OFF).
- **Kebijakan `WinVerifyTrust` (1A):** Validasi digest Authenticode PE asli + ekstraksi signer/sertifikat PKCS#7 (`WTHelper*` terisi baik pada `STUB_WINTRUST=0` maupun `=1`) dengan kebijakan X.509 permisif untuk sertifikat code-signing bertimestamp dan root Authenticode Windows non-TLS saat `STUB_WINTRUST=0`.
- **Kedalaman NT Registry & memori (2A):** Menyatukan `NtOpenKey*`/`NtQueryValueKey` dengan `advapi32::registry_store` + `NtQueryObject(0/1/2)`; `NtRead/WriteVirtualMemory` cukup self-process dulu (tanpa RPC baca-memori lintas-proses kecuali trace membutuhkannya).

### Keputusan Teknis yang Saya Tetapkan (untuk Diperiksa Pengguna)
1. **Nama worktree & branch:** `.worktrees/wine-contract-core` pada branch `feat/wine-contract-core`.
2. **Resolusi stub `.text` in-image:** `GetProcAddress` dan penambalan IAT untuk builtin PE64 sintetis mengembalikan VA stub `.text` di dalam citra (bukan pointer host `0x5555...`), dengan stub syscall Win10 22H2 asli untuk semua `ntdll!Nt*/Zw*` ber-SSN (termasuk 5 SSN `Nt*Key`) dan lompatan RIP-relative `.hdisp` bebas `SIGSYS` untuk `Rtl*` serta DLL lainnya.
3. **11 DLL inti eager + promosi malas ~54 builtin sisanya:** `PEB->Ldr` awal hanya memuat `{main.exe, ntdll, kernel32, kernelbase}` + impor statis; `ucrtbase.dll` didaftarkan eksplisit sebagai `OverrideDisk`; builtin lain yang di-import/`LoadLibrary` dipromosikan malas menjadi citra PE64 guest-VA dan file disk `ThinPrefix` saat pertama dimuat.
4. **Partisi VA guest untuk SUD:** `< 0x5000_0000_0000` (rentang `[0x1_0000_0000, 0x5000_0000_0000)` aman bagi `wayland-runner` PIE maupun `executable-runner` statis non-PIE).
5. **Aturan skip patuh AG1 & forwarding satu-lompatan `--block-first-net-req`:** Melewati proses di bawah `C:\windows\system32\` (nol hardcode nama executable); meneruskan `--block-first-net-req` tepat satu lompatan dari `--use-steam-shim` ke game anak langsung sambil menghapus env `BLOCK_FIRST_REQ` untuk cucu proses.
6. **Fallback SHA-1/SHA-256 headless & subsistem tertunda:** Menyertakan fallback SHA-1/SHA-256 `#![no_std]` ringkas di `windows-runtime` saat `CryptoProvider` absen; menunda `secur32` Schannel, `wininet`, WoW64, `DriverMode::Host`, dan RPC baca-memori lintas-proses kecuali trace langsung membuktikan diperlukan.

### Diserahkan ke Rencana Implementasi / Builder
- Pemecahan modul/file di dalam tiap crate agar selalu mematuhi batas ukuran file `AGENTS.md` §10 (`<= 600` soft / `<= 1000` produksi hard per file `.rs`).
- Pilihan format teks atau biner ringkas untuk `<ipc_root>/proc/<pid>.meta`.
- Struktur data internal terperinci (kapasitas inline `SmallVec`, ukuran slab bump-allocator pool `LDR_DATA_TABLE_ENTRY`, penempatan helper tabel biner SMBIOS di `windows-runtime` agar lulus Miri).
- Rancangan detail unit test dan fixture PE64 E2E pada setiap milestone.
