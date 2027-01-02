# Desain Lengkap: Dukungan Wuthering Waves (DX11 & DX12 hingga 3D World, Satu Fase Terpadu)

**Tanggal:** 2026-12-31
**Status:** Siap ditinjau & disetujui pengguna (builder check selesai)

## 1. Tujuan & Latar Belakang
Setelah HSR (`PROFILE=hsr`) dan ZZZ (`PROFILE=zzz`) berjalan stabil pada `Dolphin-Shadow` serta fondasi kompatibilitas hardware/distro (`hw_info`, GPU hybrid, audio fallback, `doctor`) selesai di `main` (`4e04473`), target multi-game berikutnya adalah **Wuthering Waves** (`/home/budicuy/Game/wuwa`) sampai **tembus 3D world** untuk **DX11 dan DX12** — sekaligus membangun kapabilitas generik ala Wine di `Dolphin-Shadow` (direct NT VM syscalls, parser PE `.rsrc`, CoreCLR runtime support, DLL system32 override, executable disable, dan virtual file penanda) agar seluruh game Unreal Engine 4/5 + CoreCLR + DX12 Agility SDK lain ikut terbantu.

### Fakta Terverifikasi dari Diagnostik Awal (`dolphin-shadow`, `dolphin-proton`, & `dwproton`)
1. **Peluncuran & Argumen:**
   - `Wuthering Waves.exe` adalah UE4 *BootstrapPackagedGame* yang membaca path target `Client\Binaries\Win64\Client-Win64-Shipping.exe` dari `.rsrc` (`RT_RCDATA id=201`) dan nama proyek `Client` (`id=202`). Saat ini di `Dolphin-Shadow`, `kernel32!FindResourceW` masih stub `0x0`, sehingga wrapper langsung menampilkan pesan error dan keluar.
   - `Client-Win64-Shipping.exe` mewajibkan `-krqlv=uhd` (atau `hd`/`sd`), kalau tidak akan berhenti dengan `kuro: Use launcher to start game!`. Pengguna juga meminta `-SkipSplash` sebagai argumen default agar loading lebih cepat tanpa layar splash.
   - Terverifikasi pada `dolphin-proton` & `dwproton`: `SteamGameId`/`SteamAppId`/`STEAM_COMPAT_APP_ID` **tidak dibutuhkan**; tanpa env Steam sama sekali, baik `-dx11` maupun `-dx12` lolos hingga `Game Engine Initialized`, `.NET CoreCLR` (`Sharphereal`), dan `HotFixManager-SdkLogin` (`ShowSdkLogOutState`).
2. **AntiCheatExpert (ACE):**
   - `Client-Win64-Shipping.exe` men-spawn `ACE-Setup64.exe -install -g6095005` & `ACE-Service64.exe`, lalu mendaftarkan service `ACE-BASE` (`ACE-BASE.sys`).
   - Terverifikasi di log `dolphin-proton`: bahkan ketika `ACE-BASE.sys` gagal/crash di `winedevice.exe`, `Client-Win64-Shipping.exe` tetap lanjut penuh ke UE4 + CoreCLR + Kuro SDK. Dengan demikian `driver_mode = safe` (Virtual SCM tanpa mengeksekusi `.sys`) sudah sesuai kontrak yang aman dan bersih.
3. **Blocker #1 Saat Ini di `Dolphin-Shadow`:**
   - `Client-Win64-ShippingBase.dll` (packer/wrapper 38,6 MB, import statis hanya `LoadLibraryA`) langsung mengeksekusi **direct NT syscall `ssn=0x18` (`NtAllocateVirtualMemory`)** lewat stub `ntdll.dll`.
   - Karena `nt_syscall_trap.rs` belum menyalurkan `0x18` (mengembalikan `STATUS_NOT_IMPLEMENTED`), base pointer tetap `0x0` dan packer langsung `SIGSEGV` di `0x0 + 0x6ff4aa`.
4. **Simbol Statis yang Sudah Teridentifikasi Kurang:**
   - `coreclr.dll` (4 simbol): `kernel32!GetCurrentThreadStackLimits`, `kernel32!CancelSynchronousIo`, `winmm!timeSetEvent`, `winmm!timeGetDevCaps` (+ `winmm!timeKillEvent` pasangannya).
   - `Wuthering Waves.exe` (3 simbol + `.rsrc`): `kernel32!FindResourceA/W`, `FindResourceExA/W`, `LoadResource`, `LockResource`, `SizeofResource`, `kernel32!K32EnumDeviceDrivers`, `kernel32!K32GetDeviceDriverBaseNameW`, `shlwapi!PathFileExistsW` (dan `PathFileExistsA` nyata).
5. **Kuro SDK & DX12 Agility SDK:**
   - Kuro SDK men-spawn `KRSDKExternal.exe` (di Proton dinonaktifkan via `KRSDKExternal.exe=d`) serta `KRWebClient.exe` + `KRWebRender.exe` (CEF OSR; butuh file penanda `usebitmap.flag` agar halaman login tidak blank putih akibat absennya `dcomp.dll` — pada instalasi lokal saat ini berkas tersebut sudah pernah disentuh launcher sebelumnya, namun pada instalasi bersih pengguna lain berkas itu belum ada sehingga VFS tetap menyediakannya tanpa memodifikasi folder game).
   - Folder `Client/Binaries/Win64/D3D12/` berisi `D3D12Core.dll` (Microsoft Agility SDK) yang akan bertabrakan dengan `vkd3d-proton` (`C:\windows\system32\d3d12core.dll`) bila tidak ada mekanisme override `system32` di loader.

## 2. Tujuan, Non-Tujuan, & Anti-Tujuan
- **Goals (Satu Fase Terpadu — Validasi `/tmp/wuwa_lab/` → Port Bersih ke Worktree):**
  - Menyediakan fondasi generik ala Wine di runtime inti:
    1. Direct NT VM syscalls (`NtAllocateVirtualMemory` `0x18`, `NtFreeVirtualMemory` `0x1E`, `NtAllocateVirtualMemoryEx` `0x6B`) + ekspor `Zw*`/`Nt*` konsisten.
    2. Parser PE `.rsrc` `#![no_std]` Miri-tested di `portable-executable` + implementasi nyata `FindResource*`/`LoadResource`/`LockResource`/`SizeofResource` di `kernel32` (mendukung `Wuthering Waves.exe` *BootstrapPackagedGame*).
    3. Implementasi simbol dasar CoreCLR & bootstrapper (`GetCurrentThreadStackLimits` dari `TEB`, `CancelSynchronousIo`, `timeGetDevCaps`/`timeSetEvent`/`timeKillEvent`, `K32EnumDeviceDrivers`/`K32GetDeviceDriverBaseNameW`, `PathFileExistsA/W`).
    4. Perluasan generik `profiles/*.conf` & `CompatOptions`: `disabled_exes`, `system32_override_dlls`, dan `virtual_files` (suffix path virtual di `HostFilesystem` tanpa menulis ke folder game), serta penambahan `profiles/wuwa.conf` (`default_args = -krqlv=uhd -SkipSplash`, `system32_override_dlls = d3d12.dll, d3d12core.dll`, `disabled_exes = KRSDKExternal.exe`, `virtual_files = ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag`).
  - Memvalidasi tuntas di `/tmp/wuwa_lab/` seluruh jalur runtime yang terungkap pasca unpacker (`Client-Win64-ShippingBase.dll`), CoreCLR (`Sharphereal`), UE4 4.26.2, Kuro SDK login WebView (`KRWebClient.exe`/`KRWebRender.exe`), **DX11 (`-dx11`)** dan **DX12 (`-dx12` via `vkd3d-proton`)**, hingga tampil **halaman login** dan **tembus 3D world** (login manual pengguna saat layar login muncul) dengan bukti screenshot nyata (`read_file`).
  - Setelah `/tmp/wuwa_lab/` 100% terbukti valid, membuat worktree bersih `.worktrees/wuwa-support` dari `main` dan mengimplementasikan ulang **hanya** perubahan minimal yang terbukti terpakai (TDD penuh, clippy 0 warning, Miri 0 UB/leak, nol kode bekas eksperimen/legacy, verifikasi ulang screenshot live + zero-regression `dx12_smoke.exe`, ZZZ, dan HSR).
- **Non-Goals:**
  - Mengeksekusi driver kernel `.sys` (`ACE-BASE.sys`, `ACE-CORE.sys`) di userspace atau membangun `ntoskrnl.exe` full emulator.
  - Memodifikasi berkas apapun di `/home/budicuy/Game/wuwa` (termasuk tidak menyentuh `usebitmap.flag` fisik di folder game; menggunakan virtual file di VFS).
  - Memodifikasi `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`, `/mnt/SSD_Data/GAME/*`, atau `/tmp/hsr_live/user_registry.bin`.
  - Merge ke `main` sebelum terbukti lolos pengujian live dengan screenshot nyata.
- **Anti-Goals:**
  - Menebak-nebak atau menulis ratusan stub DLL yang tidak pernah dipanggil game tanpa bukti trace runtime/debugger.
  - Melanggar `AGENTS.md` §2/§10 (menaruh nama game `wuwa`/`wuthering`/`kuro`/`ace` di dalam `crates/`, menambah `#[allow]`, `.unwrap()`, `.expect()`, merusak `#![no_std]` di 4 crate inti, atau melewati batas 1.000 prod / 1.200 total baris per file `.rs`).
  - Memecah kompatibilitas HSR, ZZZ, atau `dx12_smoke.exe`.

## 3. Batasan & Disiplin Kerja (`AGENTS.md` & Aturan Pengguna)
- **Wajib Validasi di `/tmp` Dulu Sebelum Bikin Worktree (Anti-Bloat & Nol Kode Bekas Eksperimen):**
  - **Tahap Lab (`/tmp/wuwa_lab/`):** Salin kode `main` saat ini ke direktori sementara `/tmp/wuwa_lab/` (di luar git repo utama; **belum membuat `.worktrees/wuwa-support`**). Seluruh investigasi, diagnosis crash (`gdb`, `llvm-symbolizer`, `.pdata`, `--trace-loader`, perbandingan Wine/`dwproton`), dan pembuktian solusi dilakukan di `/tmp/wuwa_lab/` dengan prefix uji di `/tmp/wuwa_pfx_*`.
  - **Gerbang Bukti Tahap Lab:** Lab `/tmp/wuwa_lab/` baru dinyatakan **VALID** apabila Wuthering Waves benar-benar berjalan dan menampilkan **tampilan halaman login** (serta tembus **3D world** untuk DX11 & DX12 saat diuji login) dengan **bukti screenshot nyata** yang diperiksa langsung lewat `read_file`, disertai catatan eksak daftar minimal perubahan yang terbukti dipakai.
  - **Tahap Implementasi Bersih (Worktree Baru di Akhir):** Baru setelah lab `/tmp/wuwa_lab/` terbukti 100% valid dengan screenshot, buat worktree bersih `.worktrees/wuwa-support` (branch `feat/wuwa-support`) dari `main`, lalu port **hanya** perubahan minimal yang terbukti berhasil (nol kode bekas percobaan, nol stub tak terpakai, nol pembengkakan binary) dengan disiplin TDD penuh (RED→GREEN, clippy 0 warning, Miri 0 UB/leak), verifikasi ulang screenshot live + zero-regression ZZZ/HSR/DX12 smoke, dan hapus `/tmp/wuwa_lab/`. Tidak ada merge ke `main` sebelum seluruh gerbang lulus.
- **Tiga Referensi Utama Kontrak ABI & Runtime (WAJIB READ-ONLY, dilarang diubah):**
  1. **Source Code Wine (`wine-cachyos`):** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/build/src/wine-cachyos/` — rujukan utama untuk kontrak eksak `ntdll` (`unix/virtual.c`, `loader.c`, `resource.c`, `thread.c`), `kernel32`/`kernelbase`, `winmm`, `shlwapi`, `ole32`, `user32`, `ws2_32`, dan penanganan SEH/CoreCLR/CEF (clean-room Rust mengikuti kontrak ABI Wine, bukan menyalin kode C).
  2. **dwproton (`dwproton-11.0-20`):** `/home/budicuy/.local/share/nadare/runners/dwproton-11.0-20-x86_64/` — rujukan utama untuk debugging trace detail (`WINEDEBUG=+loaddll,+process,+seh,+ntdll,+virtual`, `PROTON_LOG=1`) serta `protonfixes/gamefixes-steam/3513350.py` dan `proton` compat flags (`noopwr`, `noxalia`).
  3. **dolphin-proton:** `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/` & `/home/budicuy/.local/share/dolphin-launcher/runners/Dolphin-Proton/current/` — rujukan aturan launcher (`rules/wuwa.json`), patch Wine (`patches/wine/0001..0006`), dan pembanding live run cepat DX11/DX12.
  - Seluruh diagnosis crash di `/tmp/wuwa_lab/` wajib menggunakan `gdb`, `llvm-symbolizer`, `.pdata` unwind, dan perbandingan langsung terhadap ketiga referensi di atas sesuai `AGENTS.md` §9 — dilarang menebak-nebak.
- **Kepatuhan Mutlak Rust & Miri:**
  - Header baris 1 `// Copyright (c) budicuy by dolphin developer 2026`.
  - Nol `#[allow(...)]`, nol `.unwrap()`/`.expect()`, `cargo clippy --workspace --all-targets -- -D warnings` 0 warning.
  - 4 crate inti tetap `#![no_std]`; `portable-executable` (termasuk parser `.rsrc` baru) dan `windows-runtime` wajib lulus `cargo +nightly miri test` 0 UB / 0 leak.
  - Nama game **hanya** boleh ada di file profil eksternal `profiles/wuwa.conf` (di luar `crates/`).

## 4. Pendekatan yang Dipertimbangkan
1. **Pendekatan A (Satu Fase Terpadu: Lab `/tmp/wuwa_lab/` → Port Bersih ke Worktree — Dipilih Pengguna):**
   - Seluruh validasi DX11 + DX12 (fondasi §5.1–§5.4 + penutupan celah runtime yang terungkap pasca unpacker sampai layar login & 3D world) diselesaikan dan dibuktikan screenshot dulu di salinan terpisah `/tmp/wuwa_lab/`, lalu di-port satu kali secara bersih (TDD penuh, nol kode bekas eksperimen) ke worktree `.worktrees/wuwa-support`.
   - *Alasan dipilih:* Paling valid, bebas kode eksperimen/legacy, bebas pembengkakan binary, tidak terpecah menjadi banyak siklus review/merge.
2. **Pendekatan B — Upfront DLL Sweep di Worktree Langsung:**
   - Menulis 30–60 DLL sekaligus di worktree sebelum uji live. Ditolak karena rawan kode tak terpakai dan mencemari worktree dengan kode percobaan.
3. **Pendekatan C — Direct-Launch Only (Tanpa `.rsrc` `Wuthering Waves.exe`):**
   - Melewati parser `.rsrc`. Ditolak karena parser `.rsrc` kecil, `#![no_std]` bersih, dan berguna untuk seluruh game UE4/UE5.

## 5. Rincian Desain Arsitektur

### 5.1 Direct NT Virtual Memory Syscalls (`linux-host`)
Mengikuti kontrak ABI `dlls/ntdll/unix/virtual.c` pada Wine / Windows 10 22H2 (ditempatkan di submodul baru `crates/linux-host/src/win32/ntdll/virtual_mem.rs` karena `ntdll/mod.rs` sudah 1.196/1.200 baris):
- **SSN baru di `crates/linux-host/src/platform/nt_syscall_trap.rs`:**
  - `SSN_NT_ALLOCATE_VIRTUAL_MEMORY = 0x18` (identik di Win10 22H2 & `ntdll_syscalls.rs`).
  - `SSN_NT_FREE_VIRTUAL_MEMORY = 0x1E` (identik di Win10 22H2 & `ntdll_syscalls.rs`).
  - `SSN_NT_ALLOCATE_VIRTUAL_MEMORY_EX = 0x6B` (*keputusan desain implementer:* cocok terhadap tabel `NTDLL_CONTIGUOUS_SYSCALLS` sintetis kita di `ntdll_syscalls.rs:113` tanpa memecah invarian indeks kontigu atau bertabrakan dengan `0x76`; jika pengujian live kelak mencatat `[NT-SYSCALL-MISS] ssn=0x76` hardcoded Win10 22H2, migrasi tabel SSN akan dilakukan berdasarkan bukti empiris).
- **Handler di `crates/linux-host/src/win32/ntdll/virtual_mem.rs`:**
  - `ntdll_zw_allocate_virtual_memory(process_handle, base_address_io: *mut u64, zero_bits: u64, region_size_io: *mut u64, allocation_type: u32, protect: u32) -> u32`:
    - Validasi pointer `base_address_io` dan `region_size_io` non-null (`STATUS_INVALID_PARAMETER`), dan `*region_size_io > 0`.
    - Cek `process_handle` adalah current process (`0xFFFF_FFFF_FFFF_FFFF` atau PID aktif; proses asing → `STATUS_INVALID_HANDLE`).
    - Pertahankan invarian arena guest `[GUEST_VA_MIN = 4 GiB, GUEST_VA_MAX = 0x5000_0000_0000)` serta `STATIC_EXCLUDE_LEN = GUEST_VA_MIN` (dan **jangan** mengubah perilaku `virtual_alloc_inner` untuk `kernel32!VirtualAlloc` agar nol regresi pada HSR/ZZZ — *keputusan desain implementer*).
    - Baca `(req_base, req_size)`:
      - Jika `req_base != 0`: bulatkan `req_base` ke bawah ke batas halaman `0x1000` (atau `0x10000` untuk `MEM_RESERVE`), tambahkan selisih ke `req_size`, bulatkan `req_size` ke atas kelipatan `0x1000`. Jika `req_base < GUEST_VA_MIN` atau `req_base + aligned_size > GUEST_VA_MAX`, kembalikan `STATUS_CONFLICTING_ADDRESSES` (`0xC000_0018`). Untuk `MEM_RESERVE` pada alamat tetap `req_base != 0`, lakukan reservasi ketat (`MAP_FIXED_NOREPLACE`) dan kembalikan `STATUS_CONFLICTING_ADDRESSES` bila tumpang-tindih (bukan diam-diam relokasi); untuk `MEM_COMMIT` saja pada range ter-reserve, commit in-place lewat jalur commit `VirtualMemoryManager`.
      - Jika `req_base == 0`: hitung batas atas dari `zero_bits` (`zero_bits == 0` → `GUEST_VA_MAX`; `1..=31` → `min(GUEST_VA_MAX, (1u64 << (64 - zero_bits)) - 1)`; bitmask `>= GUEST_VA_MIN` → `min(GUEST_VA_MAX, zero_bits)`). Jika batas atas `< GUEST_VA_MIN` (mis. `zero_bits >= 32` meminta alamat `< 4 GiB`), kembalikan `STATUS_NO_MEMORY` (`0xC000_0017`) sambil mencatat log diagnostik agar invarian SUD `< 4 GiB` tetap aman.
    - Jika berhasil, tulis alamat hasil ke `*base_address_io` dan ukuran ter-align ke `*region_size_io`, kembalikan `STATUS_SUCCESS` (`0`).
  - `ntdll_zw_free_virtual_memory(process_handle, base_address_io: *mut u64, region_size_io: *mut u64, free_type: u32) -> u32`:
    - Validasi `free_type` (`MEM_RELEASE = 0x8000` atau `MEM_DECOMMIT = 0x4000`, tidak keduanya sekaligus; jika `MEM_RELEASE`, `*region_size_io` harus `0`).
    - Delegasikan ke `win64_virtual_free` dan perbarui `*base_address_io` / `*region_size_io` sesuai kontrak NT.
  - `ntdll_zw_allocate_virtual_memory_ex(process_handle, base_address_io, region_size_io, allocation_type, page_protection, extended_parameters, extended_parameter_count) -> u32`:
    - Signature tepat **7 argumen** (tanpa `zero_bits`, sesuai Wine `dlls/ntdll/unix/virtual.c:5692`), mendelegasikan ke logika alokasi yang sama dengan pembacaan batas opsional dari `MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS` bila disediakan.
- Daftarkan ekspor `NtAllocateVirtualMemory`, `ZwAllocateVirtualMemory`, `NtFreeVirtualMemory`, `ZwFreeVirtualMemory`, `NtAllocateVirtualMemoryEx`, `ZwAllocateVirtualMemoryEx` di resolver `ntdll` (untuk `GetProcAddress` langsung maupun direct syscall).

### 5.2 Parser PE32+ `.rsrc` (`portable-executable`) & Win32 Resource API (`linux-host`)
- **Parser `#![no_std]` Miri-tested (`crates/portable-executable/src/resource.rs`):**
  - Struct ABI `#[repr(C)]` dengan compile-time `size_of`/`offset_of!` assert:
    - `ImageResourceDirectory` (16 byte)
    - `ImageResourceDirectoryEntry` (8 byte)
    - `ImageResourceDataEntry` (16 byte)
  - Tipe lookup:
    - `pub enum ResourceId<'a> { Id(u16), Name(&'a [u16]) }`
    - `pub struct ResourceDataLocation { pub data_rva: RelativeVirtualAddress, pub size: u32, pub code_page: u32 }`
  - `pub fn find_resource_in_mapped_image(image_base: &[u8], rsrc_rva: RelativeVirtualAddress, rsrc_size: u32, res_type: ResourceId<'_>, res_name: ResourceId<'_>, language: u16) -> Result<ResourceDataLocation, PeError>`:
    - Menelusuri pohon 3 tingkat (`Type -> Name -> Language`) dengan perbandingan nama UTF-16LE case-insensitive ASCII (sesuai Windows/Wine `LdrFindResource_U`).
    - Bila `language == 0`, memilih entri bahasa pertama (atau `0x0409` en-US jika ada lalu fallback entri pertama).
    - Menjaga semua batas offset terhadap `rsrc_size` dan `image_base.len()` untuk mencegah OOB / siklus loop (kedalaman maksimum tetap 3).
- **Integrasi `kernel32` (`crates/linux-host/src/win32/kernel32/`):**
  - Simpan direktori `.rsrc` `(rva, size)` pada `LoadedImageData` di `ModuleLoader` saat `map_and_init_pe`.
  - Implementasi nyata `FindResourceA`, `FindResourceW`, `FindResourceExA`, `FindResourceExW`:
    - `hModule == 0` berarti modul executable utama (`main_exe_handle`).
    - Jika pointer `lpType`/`lpName` bernilai `< 0x10000` (`IS_INTRESOURCE`), gunakan `ResourceId::Id`; jika `>= 0x10000`, baca string ANSI/UTF-16LE (termasuk format `"#123"` yang di-parse sebagai ID numerik sesuai kontrak Windows/Wine!).
    - Kembalikan `HRSRC` = pointer langsung ke `IMAGE_RESOURCE_DATA_ENTRY` di dalam image terpetakan (identik dengan kontrak Wine/Windows, nol alokasi heap dan tetap valid selama modul termuat!).
  - `LoadResource(hModule, hResInfo)`: memvalidasi `hResInfo` menunjuk `IMAGE_RESOURCE_DATA_ENTRY` valid di dalam modul dan mengembalikan alamat data `module_base + data_rva` sebagai `HGLOBAL`.
  - `LockResource(hResData)`: mengembalikan `hResData` secara langsung (persis kontrak Windows/Wine).
  - `SizeofResource(hModule, hResInfo)`: membaca field `Size` (`u32`) dari `IMAGE_RESOURCE_DATA_ENTRY`.

### 5.3 Simbol CoreCLR & Bootstrapper yang Sudah Teridentifikasi (`linux-host` + `windows-runtime`)
- **`kernel32.dll`:**
  - `GetCurrentThreadStackLimits(low_limit: *mut u64, high_limit: *mut u64)`: membaca langsung dari `TEB` thread aktif (`gs:[0x10]` = `StackLimit`, `gs:[0x08]` = `StackBase`), sama persis seperti Windows/Wine.
  - `CancelSynchronousIo(h_thread: u64) -> i32`: mengembalikan `0` + `ERROR_NOT_FOUND` (`1168`) bila tidak ada I/O sinkron yang tertunda (kontrak aman Windows untuk CoreCLR).
  - `K32EnumDeviceDrivers(lp_image_base: *mut u64, cb: u32, lpcb_needed: *mut u32) -> i32` dan `K32GetDeviceDriverBaseNameW(image_base: u64, lp_base_name: *mut u16, n_size: u32) -> u32`: melaporkan 0 driver kernel (atau daftar sintetis aman) tanpa error, memenuhi import `Wuthering Waves.exe`.
- **`winmm.dll`:**
  - `timeGetDevCaps(ptc: *mut TimeCapsLayout, cbtc: u32) -> u32`: menulis `{ wPeriodMin: 1, wPeriodMax: 1_000_000 }` (struct `#[repr(C)]` 8 byte + compile-time assert), return `TIMERR_NOERROR` (`0`).
  - `timeSetEvent(u_delay: u32, u_resolution: u32, fptc: u64, dw_user: u64, fu_event: u32) -> u32` dan `timeKillEvent(u_timer_id: u32) -> u32`: implementasi multimedia timer one-shot/periodic ringan menggunakan thread timer (atau ID unik yang memicu callback `extern "win64" fn(u32, u32, u64, u64, u64)`), dibutuhkan oleh CoreCLR GC/timer thread.
- **`shlwapi.dll`:**
  - `PathFileExistsW(psz_path: *const u16) -> i32` dan `PathFileExistsA(psz_path: *const u8) -> i32`: memanggil `HostFilesystem::stat_entry` (termasuk memeriksa `virtual_files`!) sehingga mengembalikan `1` bila file/direktori ada dan `0` bila tidak ada.
- Daftarkan semua simbol baru ke katalog `windows-runtime/src/symbols/` agar `dolphin-shadow inspect` langsung melaporkannya `[READY]`.

### 5.4 Perluasan Generik Profil & VFS (`windows-runtime` + `linux-host` + `wayland-runner`)
Tanpa menyebut nama game apa pun di `crates/` (`AGENTS.md` §10):
- **Kunci baru pada `profiles/*.conf` (`crates/wayland-runner/src/profile.rs`) & `CompatOptions` (`crates/windows-runtime/src/core/compat_config.rs`):**
  - `disabled_exes = <csv>` (mis. `KRSDKExternal.exe`): daftar basename `.exe` (case-insensitive) yang ditolak secara bersih oleh `CreateProcessA/W` (mengembalikan `0` dengan `ERROR_ACCESS_DENIED` / `ERROR_FILE_NOT_FOUND` sesuai gaya Wine `exe=d`), dan diteruskan ke proses anak lewat `--disable-exe=<csv>`.
  - `system32_override_dlls = <csv>` (mis. `d3d12.dll, d3d12core.dll`): daftar basename `.dll` yang pada `ModuleLoader::resolve_dll_path_with_fallbacks` **diprioritaskan dari `C:\windows\system32\`** sebelum mencari di path eksplisit/direktori executable (menghindari tabrakan Microsoft Agility SDK lokal `D3D12/D3D12Core.dll` melawan `vkd3d-proton`, persis fungsi `WINEDLLOVERRIDES="d3d12=n;d3d12core=n"`), diteruskan lewat `--system32-override=<csv>`.
  - `virtual_files = <csv>` (mis. `ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag`): daftar **akhiran path (path suffix) ter-normalisasi case-insensitive pada batas separator `\`/`/`** (*keputusan desain implementer:* pencocokan berbasis suffix boundary membuat satu profil `wuwa.conf` bekerja seragam baik saat diluncurkan lewat `Wuthering Waves.exe` (`D:\Client\Binaries\Win64\ThirdParty\...`) maupun langsung `Client-Win64-Shipping.exe` (`D:\ThirdParty\...`), tanpa bergantung pada root `D:\`). `HostFilesystem` memperlakukan path yang cocok sebagai file kosong (0 byte, read-only) yang **ada** pada `stat_entry` / `CreateFileW(OPEN_EXISTING)` / `GetFileAttributesW` / `PathFileExistsW`, tanpa memodifikasi satu byte pun di folder game asli, dan diteruskan ke proses anak lewat `--virtual-file=<suffix>`. Karena berkas fisik `usebitmap.flag` sudah ada di `/home/budicuy/Game/wuwa`, verifikasi intersepsi `virtual_files` wajib dibuktikan secara terpisah lewat unit test `HostFilesystem` pada direktori temp kosong tanpa berkas fisik.
- **Profil baru `profiles/wuwa.conf`:**
  ```ini
  # Profil bawaan untuk Wuthering Waves (DX11 & DX12)
  match_exe = Wuthering Waves.exe, Client-Win64-Shipping.exe
  stub_wintrust = true
  compat_builtin_dos_stub = true
  disabled_exes = KRSDKExternal.exe
  system32_override_dlls = d3d12.dll, d3d12core.dll
  virtual_files = ThirdParty/KrPcSdk_Global/KRSDKRes/KRSDKWebViewOSR/usebitmap.flag
  default_args = -krqlv=uhd -SkipSplash
  ```
  - Pengguna dapat menjalankan mode DX11 dengan menambahkan `-dx11` (atau mode DX12 default / `-dx12`), baik lewat `Wuthering Waves.exe` maupun langsung `Client-Win64-Shipping.exe`.

### 5.5 Alur Eksekusi Satu Fase: Lab `/tmp/wuwa_lab/` → Port Bersih ke Worktree
Tidak dipecah menjadi banyak fase terpisah; hanya ada **2 gerbang berurutan dalam satu eksekusi**:
1. **Gerbang 1 — Lab Validasi `/tmp/wuwa_lab/` (BELUM membuat worktree):**
   - Salin repo `main` ke `/tmp/wuwa_lab/` (di luar git repo).
   - Terapkan fondasi §5.1–§5.4 dan jalankan `Client-Win64-Shipping.exe` (`-dx11` & `-dx12` dengan `-krqlv=uhd -SkipSplash`) serta `Wuthering Waves.exe` pada prefix `/tmp/wuwa_pfx_dx11` & `/tmp/wuwa_pfx_dx12`.
   - Diagnosis setiap missing symbol / NT syscall / crash / CoreCLR / Kuro SDK WebView / DX12 RHI secara eksak (`gdb`, `.pdata`, kontrak Wine/`dwproton`) dan selesaikan di `/tmp/wuwa_lab/` hingga:
     - **Halaman login Wuthering Waves** tampil bersih di DX11 dan DX12 (dibuktikan screenshot via `read_file`), dan
     - Jalur login Kuro SDK + masuk **3D world** (DX11 & DX12) diverifikasi (setelah login manual pengguna saat jendela login siap) dengan screenshot.
   - Tulis catatan ringkas daftar eksak perubahan minimal yang terbukti terpakai (buang seluruh eksperimen yang gagal atau tidak terpakai).
2. **Gerbang 2 — Port Bersih ke Worktree `.worktrees/wuwa-support` (di akhir, satu kali):**
   - Baru setelah Gerbang 1 terbukti 100% valid dengan screenshot, buat worktree bersih `.worktrees/wuwa-support` (`feat/wuwa-support`) dari `main`.
   - Port **hanya** perubahan minimal tervalidasi dengan disiplin TDD penuh (RED→GREEN, `cargo clippy --workspace --all-targets -- -D warnings` 0 warning, `cargo +nightly miri test` 0 UB/leak, batas ukuran file `AGENTS.md`).
   - Verifikasi ulang live dari binary worktree (screenshot layar login/world DX11 & DX12 + zero-regression `dx12_smoke.exe`, `PROFILE=zzz`, `PROFILE=hsr` + repackage tarball), lalu hapus `/tmp/wuwa_lab/` dan prefix uji `/tmp/wuwa_pfx_*`. Tidak ada merge ke `main` sebelum disetujui pengguna.

## 6. Yang Diserahkan ke Implementer
- Urutan pemecahan task pada plan tunggal (`docs/superpowers/plans/2026-12-31-wuwa-support.md`): **Task 1–2** melakukan penyalinan ke `/tmp/wuwa_lab/` dan validasi tuntas DX11 & DX12 sampai terbukti **screenshot tampilan halaman login & 3D world** + daftar minimal perubahan yang terpakai; **Task 3+** baru membuat worktree bersih `.worktrees/wuwa-support` dan mengimplementasikan ulang hanya solusi tervalidasi secara TDD ketat (nol kode bekas eksperimen).
- Pemisahan submodul agar tidak ada file `.rs` yang menembus batas 1.000 baris produksi / 1.200 baris total (perhatian khusus: `cli.rs` saat ini 1.064 baris total — flag baru `--disable-exe`, `--system32-override`, `--virtual-file` perlu dipisahkan helper/testnya agar `cli.rs` tetap nyaman di bawah 1.150 baris!).
- Penanganan detail error code `NtAllocateVirtualMemory` / `NtFreeVirtualMemory` dan `timeSetEvent` cleanup saat proses keluar.
