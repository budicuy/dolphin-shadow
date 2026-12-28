# Dolphin-Shadow — Spesifikasi Desain Milestone 0: Runtime Portable Executable Pure Rust `no_std` & Debugger Simbol

> **Status:** Siap Disetujui (builder check selesai & sudah dimasukkan)
> **Lokasi Workspace:** `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (terisolasi penuh dari `dolphin-proton`)
> **Tanggal:** 2026-12-29
> **Kebijakan Header Copyright:** `// Copyright (c) budicuy by dolphin developer 2026`

---

## 1. Tujuan & Alasan Dibuat

Proyek ini membangun fondasi runtime kompatibilitas Windows 64-bit berbahan **pure Rust `#![no_std]`** dari nol di repositori terpisah (`/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`), sepenuhnya independen dari `dolphin-proton` serta bebas dari kode C Wine, binary `.dll` Wine, maupun protokol wire internal `wineserver` Wine (`server_protocol.h`).

Pengalaman eksperimen sebelumnya menunjukkan bahwa menyalin protokol internal Wine sambil langsung melakukan debugging pada game besar UE4 + Chromium (`Wuthering Waves`) membuat kita mewarisi kompleksitas tersembunyi Wine C dan memperlambat siklus debugging secara drastis. Oleh karena itu, **Dolphin-Shadow** dimulai dengan rapi dari **Level 0** — menjalankan binary Windows 64-bit `hello.exe` nyata dilengkapi debugger deteksi simbol statis dan runtime — dengan standar keamanan memori ketat (`Miri`, nol `dead_code`, nol `#[allow(clippy::...)]`), alokasi heap seminimal mungkin (`smallvec`), sinkronisasi kernel **NTSync-only**, dan arsitektur yang siap menuju grafis **Wayland-only** pada milestone berikutnya.

---

## 2. Target (Goals), Di Luar Lingkup (Non-Goals), dan Anti-Goals

### Target Milestone 0 (Goals)
1. **Menjalankan executable Windows PE32+ 64-bit asli (`hello_minimal.exe`, `hello_missing.exe`, `hello_runtime.exe`)** secara native di Linux x86-64 memakai runtime 100% pure Rust `#![no_std]` (tanpa `libstd`, tanpa `libc`, tanpa binary `.dll` Wine). Ketiga fixture dibangun secara reproducible langsung di Linux sebagai binary PE32+ freestanding (`-nostdlib`) memakai `clang --target=x86_64-pc-windows-msvc` + `llvm-dlltool` + `lld-link`.
2. **Debugger Deteksi Simbol Statis & Trap Runtime Bawaan:**
   - **Inspeksi statis (`win64-runner inspect <path.exe>`):** mem-parse Import Directory PE64 lalu menampilkan seluruh DLL dan simbol yang diimpor (nama maupun ordinal) beserta status **`READY`** (sudah tersedia di host Rust) atau **`MISSING`** (belum diimplementasikan). Siap dipakai memeriksa `hello.exe` eksternal buatan MSVC/MinGW/Rust Windows untuk memandu pengembangan CRT di M0.5/M1.
   - **Eksekusi runtime (`win64-runner run [--trace-symbols] <path.exe>`):** mengarahkan simbol yang sudah siap ke fungsi `extern "win64"` Rust, dan menambal setiap simbol yang belum tersedia ke **diagnostic trap thunk** yang mencetak `[MISSING] <dll>!<simbol> (called from 0x<rip>)` lalu keluar rapi tanpa `SIGSEGV`. Opsi `--trace-symbols` mencatat setiap panggilan API Win64 beserta nilai kembaliannya.
3. **Integrasi Kernel `/dev/ntsync` Nyata Sejak Hari Pertama:**
   - Menyediakan API Event Windows inti (`CreateEventW`, `SetEvent`, `ResetEvent`, `WaitForSingleObject`, `CloseHandle`) yang 100% ditopang langsung oleh `/dev/ntsync` (`ioctl`). Jika `/dev/ntsync` tidak tersedia, program gagal secara tegas dengan pesan diagnostik yang jelas — **tanpa fallback Fsync/Esync**.
4. **Gerbang Keamanan Memori & Kualitas Kode Ketat:**
   - Crate logika inti (`portable-executable`, `windows-runtime`) berjalan `#![no_std]` dan lulus **`cargo +nightly miri test`** dengan nol Undefined Behavior, nol kebocoran memori, dan nol pelanggaran Stacked/Tree Borrows.
   - Seluruh workspace lulus **`cargo clippy --workspace --all-targets -- -D warnings`** dengan **nol `dead_code`** dan **nol `#[allow(clippy::...)]` / `#[allow(dead_code)]`** di seluruh kode sumber (`clippy.toml` mengatur `too-many-arguments-threshold = 12` untuk mengakomodasi fungsi ABI Win64 berparameter > 7 secara bersih tanpa atribut `#[allow]`).
   - Alokasi heap seminimal mungkin memakai `smallvec` (disimpan inline di stack untuk ukuran umum, hanya *spill* ke allocator `mmap` minimal jika melebihi kapasitas inline).
5. **Standar Komentar ala Linux Kernel-Doc & Aturan Permanen `AGENTS.md`:**
   - Membuat **`AGENTS.md`** di root repo sejak commit pertama untuk mengunci aturan penamaan, header copyright, larangan `#[allow(clippy::...)]` & `dead_code`, kewajiban Miri, kewajiban `// SAFETY:` pada setiap `unsafe`, serta standar komentar fungsi ala kernel Linux.

### Di Luar Lingkup Milestone 0 (Non-Goals — Nol `dead_code` di M0)
- **Eksekusi penuh `hello.exe` ber-CRT / Rust `std`** (PE static TLS `IMAGE_DIRECTORY_ENTRY_TLS` + `gs:[0x58]`, `Fls*`, SEH unwind `Rtl*`, ekspor `ntdll.dll`/`ucrtbase.dll` — ditunda ke M0.5/M1 dan dipandu langsung oleh laporan `win64-runner inspect` pada binary Windows nyata).
- **GUI / rendering Wayland** (target Wayland-only masuk Milestone 2; tidak boleh ada modul Wayland kosong atau struct tak terpakai di M0 agar aturan nol `dead_code` terjaga ketat).
- **Dukungan X11** (dikecualikan selamanya — arsitektur Wayland-only).
- **Fallback Fsync / Esync / sinkronisasi server-side** (dikecualikan selamanya — hanya `/dev/ntsync`).
- **Memuat binary `.dll` Wine (`kernel32.dll`, `kernelbase.dll`, `ntdll.dll`)** atau mengimplementasikan `server_protocol.h` milik Wine.
- **Eksekusi 32-bit / WoW64** (khusus PE32+ x86-64).
- **Multi-process `CreateProcess`, NamedPipe/IOCP, Winsock/TLS, Registry** (Milestone 1).

### Anti-Goals (Dianggap Gagal Meski `hello.exe` Berhasil Mencetak Teks)
- Ada identifier, nama crate, nama modul, nama binary, atau output CLI yang mengandung kata `dolphin` atau `shadow` (**satu-satunya** pengecualian adalah nama folder root `Dolphin-Shadow` dan header copyright `// Copyright (c) budicuy by dolphin developer 2026`).
- Singkatan kriptik pada nama crate atau modul publik (gunakan nama lengkap yang mudah dibaca: `portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `ntsync`).
- Ada `#[allow(clippy::...)]`, `#[allow(dead_code)]`, `#![allow(...)]`, atau penyembunyian warning di mana pun dalam `crates/` maupun `Cargo.toml`.
- Ketergantungan ke `std` atau `libc` pada target runtime non-test.
- Ada blok `unsafe` tanpa komentar `// SAFETY:` tepat di atasnya yang menjelaskan invarian konkretnya.
- Ada fungsi publik atau fungsi internal non-trivial tanpa komentar dokumentasi.
- Ada perubahan apa pun di folder `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`.

---

## 3. Batasan Teknis & Baseline Mesin

Hasil verifikasi langsung pada mesin pengembangan:
- **OS / Kernel:** Linux x86-64 `7.4.0-1-cachyos-bore-lto` dengan `/dev/ntsync` aktif (`crw-rw-rw-`).
- **Toolchain Rust:** `stable-x86_64-unknown-linux-gnu` (`clippy`, `rustfmt`, `rust-std-x86_64-pc-windows-msvc`, `rust-std-x86_64-unknown-none`) dan `nightly-x86_64-unknown-linux-gnu` (`miri`, `clippy`, `rust-src`).
- **Tool Cross-Build PE64 (untuk fixture tes):** `/usr/bin/clang`, `/usr/bin/lld-link`, `/usr/bin/llvm-dlltool` (tidak membutuhkan Windows SDK maupun MinGW untuk membangun fixture PE32+ freestanding `-nostdlib` melalui `.def` → `.lib` + `clang --target=x86_64-pc-windows-msvc` + `lld-link`).
- **Batasan Miri:** Miri tidak dapat mengeksekusi raw syscall Linux (`mmap`, `mprotect`, `ioctl(/dev/ntsync)`, `arch_prctl`) maupun melompat ke kode mesin x86-64 asing. Karena itu, **seluruh logika inti WAJIB berada di crate bebas syscall (`portable-executable`, `windows-runtime`)** yang diverifikasi penuh oleh `cargo +nightly miri test`, sedangkan interaksi OS diisolasi tipis di balik trait pada `linux-host`.
- **Batasan `smallvec` & `alloc`:** `smallvec` membutuhkan `alloc` (disimpan di stack hingga `N` elemen, hanya *spill* ke heap bila penuh). `linux-host` menyediakan `#[global_allocator]` minimal berbasis `mmap` Linux sehingga seluruh runtime tetap murni `#![no_std]` tanpa `libc` maupun `libstd`.

---

## 4. Pendekatan yang Dipertimbangkan

### Pendekatan A — Workspace `#![no_std]` Modular + `alloc` Minimal (`smallvec`) & Thin Linux/NTSync Host *(Dipilih)*
Empat crate terfokus dengan grafik ketergantungan searah (DAG):
1. `portable-executable` (`#![no_std]` + `alloc`, nol syscall, 100% lulus Miri)
2. `windows-runtime` (`#![no_std]` + `alloc`, nol syscall, 100% lulus Miri)
3. `linux-host` (`#![no_std]` + `alloc`, nol `libc`, syscall Linux x86-64 tipis + `/dev/ntsync` + allocator `mmap` minimal + TEB/PEB + generator trap thunk Win64)
4. `executable-runner` (`#![no_std]`, binary `win64-runner`, entry `_start` Linux langsung, subcommand `inspect` & `run`)

- **Trade-off:** Membutuhkan ~150–200 baris `unsafe` yang terisolasi dan diaudit ketat di `linux-host` (raw syscall Linux, allocator minimal, pembacaan `argv` di `_start`, dan trampoline assembly Win64). Imbalannya: murni `#![no_std]` dari ujung ke ujung, memakai `smallvec` dengan optimal, 100% cakupan Miri pada seluruh logika parsing/runtime/handle/tabel, nol `libc`/`std`, dan siap naik ke aplikasi Level 1–4 (`7z.exe`, `curl.exe`, GUI Wayland).

### Pendekatan B — Zero-Heap Total (`#![no_std]` tanpa `alloc`, pakai `arrayvec`/`heapless`)
Pemisahan 4 crate sama, tetapi menghapus `alloc` total dengan kapasitas statis tetap.
- **Alasan ditolak:** Tidak dapat menggunakan `smallvec` (memerlukan `alloc`), dan kapasitas statis cepat mentok saat naik ke aplikasi nyata sehingga memaksa refactor besar nantinya.

### Pendekatan C — Core `#![no_std]` + Binary CLI memakai `std`
Crate inti tetap `#![no_std]`, sementara binary CLI memakai `std`.
- **Alasan ditolak:** Menarik `libstd` dan `glibc` ke dalam binary runner, bertentangan dengan target pure `no_std` menyeluruh.

---

## 5. Arsitektur & Desain Detail

### 5.1 Struktur Folder & Penamaan

```text
/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/
├── AGENTS.md                          # Aturan permanen (penamaan, copyright, kernel-doc, lint, Miri)
├── Cargo.toml                         # Root workspace + [workspace.lints] ketat
├── clippy.toml                        # too-many-arguments-threshold = 12 (untuk fungsi ABI Win64)
├── docs/
│   └── superpowers/
│       └── specs/
│           └── 2026-12-29-foundation-hello-exe-design.md
├── crates/
│   ├── portable-executable/           # Parser PE32+, validator, relokasi, import inspector (Miri-pure)
│   ├── windows-runtime/               # Tipe NT, UTF-16LE/UTF-8, HandleTable, trait NtSyncBackend, SymbolRegistry (Miri-pure)
│   ├── linux-host/                    # Raw syscall Linux x86-64, allocator mmap, /dev/ntsync, TEB/PEB, trampoline Win64
│   └── executable-runner/             # Binary Linux #![no_std] `win64-runner` (`inspect` + `run`)
└── fixtures/
    └── windows-hello/                 # Skrip + sumber C minimal untuk build fixture PE64 asli via clang + lld-link
```

**Grafik Ketergantungan Crate (DAG searah):**
```text
portable-executable
        ▲
        │
windows-runtime ──► (bergantung pada smallvec; nol syscall/OS)
        ▲
        │
   linux-host   ──► (portable-executable, windows-runtime, smallvec; raw syscall Linux x86-64)
        ▲
        │
executable-runner (binary `win64-runner`, #![no_std], entry `_start`)
```

### 5.2 Tanggung Jawab Masing-Masing Crate

#### 1. `portable-executable` (`#![no_std]`, diverifikasi Miri)
- Mem-parse dan memvalidasi binary Windows PE32+ 64-bit dari `&[u8]` tanpa pointer cast tidak aman (pembaca little-endian `from_le_bytes`, konversi `TryFrom`, aritmetika `checked_add`/`checked_sub`/`checked_mul`, enum `PortableExecutableError`).
- Tipe domain `#[repr(transparent)]`: `RelativeVirtualAddress(u32)`, `FileOffset(usize)`, `VirtualAddress(u64)` agar RVA, offset file, dan alamat virtual 64-bit tidak pernah tertukar pada tingkat compiler.
- Struktur & operasi (semua field biner bertipe fixed-width `u16`/`u32`/`u64`):
  - Header DOS (`MZ`, `e_lfanew`), signature PE (`PE\0\0`), COFF File Header (`IMAGE_FILE_MACHINE_AMD64 = 0x8664`), Optional Header PE32+ (`magic = 0x020B`, `image_base: VirtualAddress`, `size_of_image: u32`, `size_of_headers: u32`, `entry_point_rva: RelativeVirtualAddress`, `section_alignment: NonZeroU32`, `subsystem: u16`, `data_directories[16]`).
  - Header section disimpan di `SmallVec<[SectionHeader; 16]>` (inline di stack untuk executable umum, hanya *spill* jika > 16 section).
  - Translasi `rva_to_file_offset(RelativeVirtualAddress) -> Result<FileOffset, PortableExecutableError>` dan validasi batas layout image (`validate_image_layout`).
  - Iterator Base Relocation Directory (`IMAGE_REL_BASED_ABSOLUTE = 0`, `IMAGE_REL_BASED_DIR64 = 10`) beserta fungsi murni `apply_relocations(image: &mut [u8], relocation_directory: DataDirectory, delta: i64)` yang diuji langsung di Miri.
  - Parser Import Directory menghasilkan `SmallVec<[ImportedLibrary; 8]>` dan `SmallVec<[ImportedSymbol; 64]>` lengkap dengan nama DLL (dinormalisasi lowercase ASCII untuk lookup), nama fungsi atau ordinal, serta RVA slot IAT (`iat_slot_rva: RelativeVirtualAddress`).

#### 2. `windows-runtime` (`#![no_std]`, diverifikasi Miri)
- **Tipe Dasar (`nt_types`):** Newtype `#[repr(transparent)]` fixed-width dengan compile-time `const` size assertion: `NtStatus(u32)` (konstanta bernama), `Handle(u64)` (termasuk pseudo-handle `STD_INPUT_HANDLE = -10`, `STD_OUTPUT_HANDLE = -11`, `STD_ERROR_HANDLE = -12`, `CURRENT_PROCESS = -1`), dan `Win32Error(u32)`.
- **Konversi UTF-16LE ↔ UTF-8 (`unicode`):** Berbasis stack (`SmallVec<[u8; 256]>` / `SmallVec<[u16; 128]>`) untuk output konsol dan API Windows akhiran `W`, menangani unpaired surrogate secara aman tanpa panic.
- **Tabel Handle (`handle_table`):** Berbasis `SmallVec<[Option<HandleEntry>; 32]>` memetakan handle Win64 (`0x0004`, `0x0008`, ...) ke objek kernel bertipe (`ConsoleStream`, `NtSyncEvent(NtSyncObjectId)`), menjamin alokasi/lookup/penutupan aman tanpa use-after-free maupun kebocoran handle (100% diuji Miri).
- **Trait Backend NTSync (`ntsync`):**
  - Memakai enum domain (bukan pasangan `bool` berderet): `EventResetMode` (`Automatic`, `Manual`), `InitialEventState` (`Nonsignaled`, `Signaled`), `EventSignalState` (`Nonsignaled`, `Signaled`), dan newtype `NtSyncObjectId(u32)`.
  - Mendefinisikan `pub trait NtSyncBackend` (`create_event(reset_mode, initial_state)`, `set_event(id)`, `reset_event(id)`, `wait_single(id, timeout_ms)`, `close_object(id)`).
  - Unit test di `windows-runtime` memakai `MockNtSyncBackend` in-memory agar seluruh semantik Event/Wait/HandleTable berjalan penuh di bawah Miri.
- **Registri Simbol & Debugger (`symbol_registry`):**
  - Tabel pencarian statis memetakan `(nama_dll_kanonis_lowercase, nama_simbol)` → `SymbolEntry { id, library, name }`, termasuk normalisasi forwarding `api-ms-win-core-*` ke `kernel32.dll`.
  - `audit_imports(imports) -> ImportAuditReport`: mengklasifikasikan setiap simbol impor menjadi `SymbolStatus::Ready(SymbolId)` atau `SymbolStatus::Missing` dalam `SmallVec`.
  - Helper formatting diagnostik bebas `std` (`core::fmt::Write` ke buffer stack) untuk laporan `inspect`, `[CALL]`, dan `[MISSING]` (menerima `VirtualAddress` untuk RIP pemanggil).

#### 3. `linux-host` (`#![no_std]`, nol `libc`, khusus Linux x86-64)
- **Raw Syscall (`syscall`):** Pembungkus inline-assembly Linux x86-64 minimal dengan newtype `#[repr(transparent)] FileDescriptor(i32)` dan `Errno(i32)` serta `NonNull<u8>` untuk pointer memori terpetakan (`read`, `write`, `openat`, `close`, `fstat`, `mmap`, `mprotect`, `munmap`, `ioctl`, `arch_prctl`, `clock_gettime`, `getpid`, `gettid`, `exit_group`). Struct ABI kernel (`LinuxStat`) memakai tipe fixed-width + `const` assertion ukuran/offset.
- **Allocator Heap Minimal (`allocator`):** `#[global_allocator]` ringkas berbasis `mmap` Linux (`MmapAllocator`) dengan *strict provenance* (`NonNull<u8>`, `byte_add`/`byte_sub`/`align_offset`, tanpa round-trip `ptr as usize as *mut T`) untuk kebutuhan *spill* `SmallVec` serta `HeapAlloc`/`HeapReAlloc`/`HeapFree`.
- **Driver Kernel `/dev/ntsync` (`ntsync_device`):**
  - Membuka `/dev/ntsync` (`O_CLOEXEC | O_NONBLOCK`). Jika tidak ada atau izin ditolak, mengembalikan `HostError::NtSyncUnavailable` dengan pesan jelas (**tidak pernah fallback ke Fsync/Esync**).
  - Mengimplementasikan `NtSyncBackend` memakai nomor `ioctl` dan struct `#[repr(C)]` fixed-width (`u32`/`u64`) sesuai Linux UAPI `<linux/ntsync.h>` (`NTSYNC_IOC_CREATE_EVENT`, `NTSYNC_IOC_EVENT_SET`, `NTSYNC_IOC_EVENT_RESET`, `NTSYNC_IOC_WAIT_ANY`) beserta compile-time `const` size assertion.
- **Pemeta Image PE & Proteksi Memori (`image_loader`):**
  - Memesan memori virtual kontigu (`mmap` -> `NonNull<u8>`, mencoba `image_base` bawaan dulu lalu fallback alamat pilihan OS + menjalankan `portable-executable::apply_relocations`), menerima `SymbolTraceMode` (`Disabled` / `Enabled`) menggantikan parameter `bool`.
  - Menyalin header & section, menambal IAT ke alamat fungsi `extern "win64"` (`VirtualAddress`) yang tersedia atau alamat trap thunk untuk simbol yang belum ada.
  - Menerapkan `mprotect` per section (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`) sesuai karakteristik section (prinsip W^X, tanpa halaman RWX yang tidak perlu).
- **TEB / PEB & Trampoline Win64 (`thread_context`, `trap_thunk`):**
  - Mengalokasikan struct `#[repr(C)]` fixed-width Thread Environment Block (`TEB`) dan Process Environment Block (`PEB`) di memori `mmap` (`NonNull<T>`) dengan compile-time `const _: () = assert!(core::mem::offset_of!(...) == ...)` dan `size_of` (`TEB.Self` di `gs:[0x30]`, `TEB.ProcessEnvironmentBlock` di `gs:[0x60]`, `TEB.LastErrorValue` di `gs:[0x68]`, stack base/limit di `gs:[0x08]`/`gs:[0x10]`, array TLS di `gs:[0x1480]`).
  - Mengatur basis register `GS` lewat `arch_prctl(ARCH_SET_GS, teb_ptr)`.
  - **Halaman Trap Thunk Simbol Hilang (Dynamic Missing-Symbol Trap):**
    - Memetakan halaman khusus berizin `RW` (`NonNull<u8>`), menyimpan alamat 64-bit `common_trap_stub` di offset 0, menulis stub x86-64 berukuran tetap 16 byte per simbol (`mov eax, <missing_idx>; jmp qword ptr [rip + rel32]` ke `[page_base + 0]`), lalu mengubah proteksi halaman menjadi `RX` (W^X ketat).
    - `common_trap_stub` menangkap return address pemanggil (`[rsp]`) dan `eax` (`missing_idx`), menyelaraskan stack ke 16 byte untuk SysV ABI, lalu memanggil `handle_missing_symbol(missing_idx, caller_rip) -> !` yang mencetak:
      `[MISSING] <dll>!<simbol> (called from 0x<rip>)`
      ke `stderr` Linux lalu keluar rapi dengan `exit_group(127)`.
  - **Tabel API Host Win64 (`win64_api`):**
    - Seluruh handler memakai konvensi panggilan `extern "win64" fn(...)` dengan parameter bertipe fixed-width (`u32`, `u64`, `i32`, pointer raw; tanpa `usize`/`isize` di signature ABI) lalu langsung mengonversi ke newtype/enum domain Rust (`Handle`, `EventResetMode`, `InitialEventState`) di dalam tubuh handler.
    - Saat `SymbolTraceMode::Enabled` (`--trace-symbols`), setiap handler mencatat `[CALL] <dll>!<simbol> -> 0x<hasil>` ke `stderr`.
    - **Daftar 24 Simbol Awal Milestone 0** (dibatasi ketat pada simbol yang benar-benar diuji oleh 3 fixture Milestone 0 agar nol `dead_code`):
      - **Konsol & Proses (`kernel32.dll`):** `GetStdHandle`, `WriteFile`, `WriteConsoleW`, `GetFileType`, `ExitProcess`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetLastError`, `SetLastError`.
      - **Heap & Memori Virtual (`kernel32.dll`):** `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapFree`, `VirtualAlloc`, `VirtualFree`.
      - **Thread-Local Storage (`kernel32.dll`):** `TlsAlloc`, `TlsGetValue`, `TlsSetValue`, `TlsFree`.
      - **Sinkronisasi NTSync (`kernel32.dll`):** `CreateEventW`, `SetEvent`, `ResetEvent`, `WaitForSingleObject`, `CloseHandle` (100% lewat `/dev/ntsync`).
      - **Forwarding API-Set:** Dinormalisasi di `SymbolRegistry` sehingga impor `api-ms-win-core-*` langsung mengarah ke handler kanonis `kernel32.dll` tanpa duplikasi kode.

#### 4. `executable-runner` (`#![no_std]`, binary `win64-runner`)
- Entry point Linux x86-64 `_start` buatan sendiri (`#![no_main]`) yang membaca `argc`/`argv` langsung dari stack awal kernel (nol `libc`, nol `crt1.o`, di-link bersih memakai `-nostartfiles`).
- Antarmuka CLI:
  - `win64-runner inspect <path.exe>` — memvalidasi PE64, mencetak ringkasan header (entry RVA, image base, jumlah section, subsystem) dan seluruh tabel impor berstatus `READY` / `MISSING` beserta ringkasan (`X ready, Y missing`).
  - `win64-runner run [--trace-symbols] <path.exe>` — memetakan image, menginisialisasi `/dev/ntsync`, TEB/PEB, IAT (handler siap + trap thunk untuk simbol hilang), mengeksekusi entry point, dan keluar dengan kode keluar dari `ExitProcess` (atau `127` bila mengenai trap simbol hilang).

---

## 6. Kualitas Kode, Standar Komentar & Aturan `AGENTS.md`

File **`AGENTS.md`** dibuat di root repositori sejak commit pertama untuk mengunci seluruh aturan wajib:

1. **Penamaan & Branding:**
   - Dilarang menggunakan kata `dolphin` atau `shadow` pada nama crate, modul, tipe, fungsi, variabel, nama binary, maupun output CLI.
   - Gunakan nama deskriptif lengkap (hindari singkatan kriptik pada nama crate/modul/API publik; `ntsync` diizinkan karena merupakan nama resmi driver kernel Linux).
   - Setiap file `.rs` wajib diawali header:
     `// Copyright (c) budicuy by dolphin developer 2026`
2. **Keamanan Memori & Lint Nol-Supresi:**
   - Root `Cargo.toml` menegakkan `[workspace.lints.rust]` (`warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`) dan `[workspace.lints.clippy]` (`all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`).
   - Root `clippy.toml` mengatur `too-many-arguments-threshold = 12` agar fungsi ABI Win64 berparameter banyak (seperti `WideCharToMultiByte` 8 argumen atau `CreateWindowExW` 12 argumen di masa depan) tetap bersih tanpa satu pun `#[allow]`.
   - **Nol `#[allow(clippy::...)]`, nol `#[allow(dead_code)]`, nol `#![allow(...)]`** di seluruh kode produksi maupun tes.
   - Seluruh crate runtime adalah `#![no_std]` dengan alokasi heap seminimal mungkin (`smallvec` inline-first).
3. **Gerbang Miri:**
   - Seluruh crate logika bebas syscall (`portable-executable`, `windows-runtime`) WAJIB lulus `cargo +nightly miri test` pada setiap perubahan.
4. **Standar Komentar ala Linux Kernel-Doc:**
   - Setiap item publik dan fungsi internal non-trivial WAJIB memiliki dokumentasi terstruktur ala Linux kernel-doc agar analisis dan refaktor di masa depan mudah dilakukan:
     ```rust
     /// apply_relocations - Menggeser alamat image PE32+ berdasarkan offset virtual.
     ///
     /// Menelusuri base relocation directory di dalam `image` dan menyesuaikan
     /// setiap entri `IMAGE_REL_BASED_DIR64` sebesar `delta` dengan aritmetika
     /// wrapping yang tervalidasi batasnya.
     ///
     /// # Parameters
     /// - `image`: Slice byte mutable yang mencakup seluruh image virtual terpetakan.
     /// - `reloc_dir`: Lokasi dan ukuran byte dari direktori `.reloc`.
     /// - `delta`: Selisih bertanda (`alamat_aktual - alamat_preferensi`).
     ///
     /// # Returns
     /// Jumlah slot 64-bit yang berhasil direlokasi.
     ///
     /// # Errors
     /// Mengembalikan `PortableExecutableError::OutOfBounds` bila blok relokasi
     /// atau slot target melampaui batas `image.len()`.
     ///
     /// # Context
     /// Fungsi `no_std` murni; melakukan nol alokasi heap dan nol syscall.
     ```
   - Setiap blok `unsafe` WAJIB memiliki komentar `// SAFETY:` tepat sebelumnya yang menjelaskan invarian runtime penjamin bebas UB.
   - Offset biner non-trivial, asumsi memory ordering, dan aturan register ABI WAJIB memiliki komentar inline ringkas yang menjelaskan *alasannya* ("why").
5. **Standar Unit Test Ketat (Pengembangan & Debugging Cepat):**
   - **Wajib TDD & Test Regresi:** Setiap fungsi publik/logika inti baru wajib memiliki unit test, dan setiap perbaikan bug wajib diawali test reproduksi yang gagal dulu sebelum kode perbaikan ditulis.
   - **Cakupan 3 Jalur Wajib:** Setiap parser, tabel, konverter, dan handler wajib menguji:
     1. *Happy path* (aliran normal),
     2. *Boundary / edge case* (input kosong, tepat di batas kapasitas inline `SmallVec` sekaligus jalur *spill* ke heap, overflow/underflow, alignment),
     3. *Error path / input rusak* (header PE terpotong, RVA di luar batas, handle invalid/double-close, unpaired UTF-16 surrogate).
   - **Penamaan & Isolasi untuk Debugging Cepat:**
     - Nama test wajib deskriptif dengan pola `<komponen>_<skenario>_<hasil_diharapkan>` (mis. `apply_relocations_out_of_bounds_returns_error`).
     - Test harus deterministik dan terisolasi penuh (tanpa ketergantungan urutan antar-test maupun state global bersama).
     - Konsisten dengan kebijakan nol `#[allow(clippy::...)]`, dilarang memakai `.unwrap()` / `.expect()` di kode test; gunakan `match` / `let ... else { panic!("konteks jelas: ...") }` atau helper assertion agar pesan error saat debugging langsung informatif.
   - **Pemisahan Test Miri vs Host Nyata:**
     - Seluruh unit test di `portable-executable` dan `windows-runtime` WAJIB lulus `cargo +nightly miri test` (menggunakan `MockNtSyncBackend` dan data biner deterministik).
     - `linux-host` dan `executable-runner` diverifikasi dengan integration test nyata terhadap ketiga fixture PE64 (`hello_minimal.exe`, `hello_missing.exe`, `hello_runtime.exe`) yang memeriksa `stdout`, `stderr` (`[MISSING]` / `[CALL]`), dan exit code secara eksplisit.
6. **Disiplin Tipe Data & ABI:**
   - **Newtype Domain (`#[repr(transparent)]`):** Pisahkan konsep berbeda dengan newtype khusus (`RelativeVirtualAddress`, `FileOffset`, `VirtualAddress`, `Handle`, `NtStatus`, `Win32Error`, `FileDescriptor`, `NtSyncObjectId`). Dilarang mengoper `u32`/`u64`/`usize`/`i32` mentah antar-domain agar compiler mencegah tertukarnya RVA, offset file, alamat virtual, handle, dan file descriptor.
   - **Tipe Fixed-Width di Batas Biner & ABI:** Semua struct header PE32+, TEB/PEB, argumen `ioctl /dev/ntsync`, struct syscall ABI (`LinuxStat`), dan seluruh fungsi `extern "win64"` wajib memakai tipe ukuran tetap (`u8`, `u16`, `u32`, `u64`, `i32`, `i64`) dengan `#[repr(C)]` serta compile-time assertion (`const _: () = assert!(core::mem::size_of::<T>() == ...)` dan `core::mem::offset_of!` untuk field krusial seperti TEB/PEB). Dilarang memakai `usize`/`isize` pada layout ABI maupun signature `extern "win64"`.
   - **Enum Pengganti Parameter `bool` Berderet:** Untuk API internal Rust (seperti `NtSyncBackend::create_event` dan mode trace loader), ganti parameter `bool` yang rawan tertukar dengan `enum` deskriptif (`EventResetMode`, `InitialEventState`, `EventSignalState`, `SymbolTraceMode`). Konversi dari nilai `i32`/`u32` Win32 cukup dilakukan di lapisan tipis `extern "win64"`.
   - **Konversi & Aritmetika Aman:** Hindari cast `as` yang berpotensi memotong bit atau menghilangkan tanda pada data input/PE; wajib gunakan `TryFrom`, `from_le_bytes`/`to_le_bytes`, serta `checked_add`/`checked_sub`/`checked_mul` untuk seluruh kalkulasi offset, alamat, dan ukuran.
   - **Tipe Ramah Miri & Stack-First:** Gunakan `NonNull<T>` / `NonZero*` bila nilai nol tidak valid, jaga *strict provenance* pointer (hindari round-trip `ptr as usize as *mut T`; gunakan `byte_add`/`byte_sub`/`align_offset`/`addr`), dan utamakan `[T; N]` atau `SmallVec<[T; N]>` dibanding alokasi heap.
   - Penegakan aturan ini dilakukan melalui desain tipe dan review tanpa menambah lint `clippy::pedantic` yang memaksa pemakaian `#[allow(...)]`.
7. **Disiplin Lingkup Target:**
   - Backend sinkronisasi: **`/dev/ntsync` saja** (jangan pernah menambahkan Fsync/Esync).
   - Backend grafis masa depan: **Wayland saja** (jangan pernah menambahkan X11).

---

## 7. Strategi Verifikasi & Fixture Pengujian

Agar Milestone 0 terverifikasi penuh dari ujung ke ujung tanpa bergantung pada instalasi Windows eksternal:
1. **Verifikasi Unit & Miri:**
   - `cargo +nightly miri test -p portable-executable -p windows-runtime` (mencakup pengujian batas PE rusak/malformed, relokasi `DIR64`, parser impor, jalur inline & *spill* `SmallVec` UTF-16LE/UTF-8, siklus hidup `HandleTable`, semantik event `MockNtSyncBackend`, dan laporan audit `SymbolRegistry`).
2. **Fixture PE64 Windows Asli (`fixtures/windows-hello/`):**
   - Dibangun langsung di Linux memakai `llvm-dlltool` + `clang --target=x86_64-pc-windows-msvc` + `lld-link` (tanpa Wine):
     - **`hello_minimal.exe`**: PE32+ asli yang memanggil `GetStdHandle(STD_OUTPUT_HANDLE)`, `WriteFile` (`"Hello from Windows PE64!\n"`), `CreateEventW`, `SetEvent`, `WaitForSingleObject`, `CloseHandle`, `ExitProcess(0)` — memverifikasi output konsol sekaligus eksekusi `/dev/ntsync` nyata di kernel Linux.
     - **`hello_missing.exe`**: PE32+ asli yang sengaja memanggil simbol yang belum tersedia (`kernel32.dll!GetVolumeInformationW`) — memverifikasi `win64-runner inspect` melapor `MISSING` dan `win64-runner run` menangkapnya rapi lewat trap thunk (`[MISSING] kernel32.dll!GetVolumeInformationW (called from 0x...)`, exit code `127`, nol segfault).
     - **`hello_runtime.exe`**: Menguji heap (`GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapFree`, `VirtualAlloc`, `VirtualFree`), TLS (`TlsAlloc`, `TlsSetValue`, `TlsGetValue`, `TlsFree`), metadata proses/thread (`GetFileType`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetLastError`, `SetLastError`), dan `WriteConsoleW` (UTF-16LE), dijalankan dengan `--trace-symbols` untuk memverifikasi pelacakan panggilan pada seluruh handler Milestone 0.
3. **Gerbang Audit Statis:**
   - `cargo clippy --workspace --all-targets -- -D warnings` (nol warning, nol `#[allow]`; `clippy.toml` mengizinkan hingga 12 parameter untuk fungsi ABI Win64).
   - Pengecekan otomatis yang memastikan nol kemunculan `#[allow(clippy` / `#[allow(dead_code` / `#![allow(` serta nol identifier `dolphin`/`shadow` di dalam `crates/` dan `Cargo.toml` (selain header copyright resmi `// Copyright (c) budicuy by dolphin developer 2026`).

---

## 8. Diserahkan ke Tahap Implementasi (Builder)

Detail teknis tingkat rendah berikut sengaja diserahkan ke rencana implementasi / builder:
- Struktur internal free-list / slab pada allocator `mmap` milik `linux-host` (selama menjaga alignment, mendukung `alloc`/`dealloc`/`realloc`, dan memiliki unit test).
- Konfigurasi linker / `rustflags` pasti (`-C link-arg=-nostartfiles`, `-C panic=abort`, dll.) untuk membangun binary `#![no_std]` `win64-runner` secara bersih di toolchain ini.
- Pemecahan sub-modul internal di tiap crate dan format lebar kolom tampilan teks pada `inspect` / `--trace-symbols`.
- Urutan penambahan simbol CRT tambahan saat pengguna menjalankan `hello.exe` eksternal buatan MSVC/MinGW di luar 24 simbol awal Milestone 0 (dipandu langsung oleh `win64-runner inspect`).
