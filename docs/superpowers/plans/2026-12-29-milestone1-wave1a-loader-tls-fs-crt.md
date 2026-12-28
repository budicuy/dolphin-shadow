# Dolphin-Shadow Milestone 1 — Wave 1A Implementation Plan (Multi-DLL Loader, Builtin Host Hook, Static TLS/FLS, Waktu, Filesystem & `msvcrt` Minimal)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengembangkan runtime `#![no_std]` Milestone 0 menjadi host multi-DLL x86-64 yang mendukung Export Directory + forwarder, `BuiltinModuleRegistry` (siap untuk `vulkan-1.dll` di M2), PE Static TLS (`gs:[0x58]` pre-sized 64 slot) & FLS, API waktu/ANSI/filesystem case-insensitive (`C:\...` → `<prefix>/...`), serta subset `msvcrt.dll` pure Rust — dibuktikan oleh 2 suite fixture PE64 freestanding (`module_loader_test.exe` + 2 DLL dan `crt_fs_tls_test.exe`) serta unit test `host_virtual_probe.dll` di `linux-host`.

**Architecture:** Tetap memakai DAG 4-crate `#![no_std]` yang sama tanpa `std`/`libc`: logika bebas syscall (`export.rs`, `tls.rs`, `path.rs`, `module_table.rs`, perluasan `symbol_registry.rs` & `handle_table.rs`) ditempatkan di `portable-executable` dan `windows-runtime` agar 100% lulus `cargo +nightly miri test`. Interaksi OS (`getdents64`, `lseek`, `mkdirat`, `ftruncate`, `nanosleep`, `DllMain`, Static TLS materialization, `win64_api` perluasan `kernel32.dll`, dan `msvcrt_api.rs`) berada di `linux-host`. Binary statis `executable-runner` (`win64-runner`) menambah opsi `--prefix <dir>` (default = direktori berkas `.exe`).

**Tech Stack:** Rust `edition = "2024"` (`rustc 1.100.1` stable, `rustc 1.103.0-nightly` + `miri`), `smallvec = { version = "1.16", default-features = false }`, raw Linux x86-64 syscalls, `clang` + `llvm-dlltool` + `lld-link` untuk membangun fixture PE64 & `.dll` freestanding langsung di Linux.

**Spec:** `docs/superpowers/specs/2026-12-29-milestone1-dxvk-foundation-design.md`

---

## Global Constraints

- **Baseline & Isolasi:** Mulai dari commit `c3df48c` (`main`) di `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`. Dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`.
- **Header Copyright & Penamaan:** Baris pertama setiap `.rs` wajib persis `// Copyright (c) budicuy by dolphin developer 2026`. Nol kata `dolphin`/`shadow` di identifier, crate, modul, `Cargo.toml`, maupun output CLI (kecuali nama folder root dan baris header copyright).
- **Lint Nol-Supresi & Nol `dead_code`:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`, nol `.expect()`, `dead_code = "deny"`, `clippy::all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `too-many-arguments-threshold = 12` di `clippy.toml`. Hanya tambahkan varian `SymbolId` / `HandleEntry` pada task yang langsung memakainya agar setiap commit tetap hijau.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):**
  - Newtype `#[repr(transparent)]`: tambahkan `ModuleHandle(u64)` (dan `FileDescriptorRaw(i32)` di `handle_table.rs` bila diperlukan) tanpa mengoper integer mentah antar-domain.
  - Struct biner `#[repr(C)]` (`ExportDirectoryHeader`, `ImageTlsDirectory64`, `LinuxStat`, `LinuxTimespec`, `LinuxDirent64Header`) dan seluruh handler `extern "win64"` wajib fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, nol `usize`/`isize`) dengan compile-time `size_of`/`offset_of!` assertions.
  - Enum deskriptif menggantikan pasangan `bool` berderet (`ModuleOrigin`, `ModuleInitState`, `DllCallReason`, `ModuleLookupFlags`, `FileAccessMode`, `FileCreationDisposition`).
  - Konversi & aritmetika aman (`TryFrom`, `from_le_bytes`/`to_le_bytes`, `checked_*`), `NonNull<T>`/`NonZero*`, dan strict provenance pointer (`byte_add`/`byte_sub`/`addr`, tanpa round-trip `ptr as usize as *mut T`).
- **Miri & Standar Komentar:** Semua crate inti bebas syscall (`portable-executable`, `windows-runtime`) wajib lulus `cargo +nightly miri test`. Semua item publik dan helper internal non-trivial memakai Linux kernel-doc (`/// nama - ringkasan`, `# Parameters`, `# Returns`, `# Errors`, `# Context`); setiap blok `unsafe` wajib diawali `// SAFETY:`.
- **Clean Release Binary:** Pengujian modul virtual/builtin `host_virtual_probe.dll` dilakukan di unit/integration test `linux-host`, **bukan** didaftarkan permanen di binary release `win64-runner`.
- **Non-Goals Wave 1A:** Tidak ada `clone`/multi-thread, Mutex/Semaphore/`WaitAll`, `SRWLock`/`ConditionVariable`, `VirtualMemoryTracker`, SEH/`.pdata` unwind (Wave 1B/1C); tidak ada `USER32`/`GDI32`/`ADVAPI32`/`SETUPAPI`/`VERSION`/Wayland/Vulkan (M2).

## Review Focus

1. **Forwarder berantai, forwarder ordinal, dan siklus dependensi DLL (`A.dll` ↔ `B.dll`):** `GetProcAddress` harus menangani rantai forwarder `a.dll!F1 -> b.dll!F2 -> c.dll!Real` serta menolak siklus tanpa infinite recursion; `module_loader` harus menangani siklus impor DLL tanpa memanggil `DllMain` dua kali pada modul yang sama. -> Dikunci di **Task 1** & **Task 5**.
2. **Path traversal (`C:\foo\..\..\etc\passwd`), separator campur (`C:/a\b`), drive non-`C:`, dan huruf campur pada filesystem Linux:** `path.rs` harus menolak traversal keluar root prefix dan drive non-`C:` (`ERROR_PATH_NOT_FOUND`); `filesystem.rs` harus mencari tiap segmen secara case-insensitive (`getdents64`) tanpa membocorkan file descriptor direktori. -> Dikunci di **Task 2** & **Task 4**.
3. **PE Static TLS (`gs:[0x58]`) dengan `size_of_zero_fill > 0`, `address_of_callbacks == 0`, dan kapasitas `MAX_STATIC_TLS_SLOTS = 64`:** Loader harus menyalin raw template, me-zero-fill tail secara tepat, mengisi `*address_of_index`, melewati callback bila pointer null, dan gagal rapi jika >64 modul ber-TLS. -> Dikunci di **Task 1** & **Task 5**.
4. **File I/O nyata vs `STD_INPUT_HANDLE` dan `WriteFile`/`ReadFile` dengan offset seek (`SetFilePointerEx`):** `CloseHandle` pada handle file harus menutup fd kernel tepat sekali dan menolak double-close; `WriteFile` ke `STD_INPUT_HANDLE` tetap ditolak; `SetFilePointerEx` + `GetFileSizeEx` harus mengembalikan ukuran 64-bit akurat. -> Dikunci di **Task 4** & **Task 6**.
5. **Integrasi `msvcrt.dll` (`_initterm`, `calloc`/`realloc`/`_aligned_malloc`/`_aligned_free`, `fopen`/`_wfopen`/`fread`/`fwrite`/`fclose`/`_fstat64`, `_wcsicmp`, `_errno`, `_lock`/`_unlock`, `abort`):** `_aligned_malloc` wajib mengembalikan pointer selaras `align` (termasuk `64` byte) yang aman dibebaskan oleh `_aligned_free`; `_fstat64` wajib mengisi `st_size` pada offset ABI x64 yang tepat; `_wfopen`/`fopen` yang gagal harus mengembalikan null dan mengisi `_errno()`. -> Dikunci di **Task 6** & **Task 7**.

---

## Peta File Perubahan Wave 1A

```text
crates/portable-executable/src/
├── error.rs          # Modify: tambah varian error Export/TLS
├── header.rs         # Modify: tambah EXPORT_DIRECTORY_INDEX=0, TLS_DIRECTORY_INDEX=9
├── export.rs         # Create: parser Export Directory, ordinal, forwarder
├── tls.rs            # Create: parser IMAGE_TLS_DIRECTORY64 (40 byte)
└── lib.rs            # Modify: re-export modul & tipe baru

crates/windows-runtime/src/
├── nt_types.rs       # Modify: tambah ModuleHandle(u64), MAX_STATIC_TLS_SLOTS=64, FileAccess/Creation enums
├── handle_table.rs   # Modify: tambah HandleEntry::File(FileDescriptorRaw)
├── path.rs           # Create: translasi path Windows C:\... -> segmen relatif Linux aman
├── module_table.rs   # Create: ModuleEntry, ModuleTable, BuiltinModuleRegistry
├── symbol_registry.rs# Modify: perluas simbol Wave 1A (kernel32.dll + msvcrt.dll)
└── lib.rs            # Modify: re-export modul & tipe baru

crates/linux-host/src/
├── syscall.rs        # Modify: tambah sys_lseek, sys_mkdirat, sys_ftruncate, sys_nanosleep, sys_getdents64
├── filesystem.rs     # Create: resolver case-insensitive prefix Linux + tabel FILE* msvcrt
├── thread_context.rs # Modify: alokasi gs:[0x58] pre-sized 64 slot TLS + FLS slots/destructors
├── module_loader.rs  # Create: loader multi-DLL, BuiltinModuleRegistry, TLS template/callbacks, DllMain, GetProcAddress
├── msvcrt_api.rs     # Create: handler extern "win64" subset msvcrt.dll
├── win64_api.rs      # Modify: integrasi module_loader, filesystem, FLS, waktu, ANSI, dan dispatch msvcrt
├── image_loader.rs   # Modify: terima prefix_dir, bootstrap EXE ke ModuleTable, jalankan Static TLS + DllMain
└── lib.rs            # Modify: re-export modul baru

crates/executable-runner/
├── src/cli.rs        # Modify: dukung `--prefix <dir>` dan tolak flag duplikat
├── src/main.rs       # Modify: teruskan prefix_dir (default: direktori .exe)
└── tests/end_to_end.rs # Modify: tambah integration test Wave 1A

fixtures/windows-m1/
├── build_fixtures.sh # Create: build plugin_core.dll, plugin_forwarder.dll, module_loader_test.exe, crt_fs_tls_test.exe
├── kernel32_m1.def
├── msvcrt_m1.def
├── plugin_core.def / plugin_core.c
├── plugin_forwarder.def / plugin_forwarder.c
├── module_loader_test.c
└── crt_fs_tls_test.c
```

---

### Task 1: `portable-executable` — Export Directory Parser & `IMAGE_TLS_DIRECTORY64`

**Files:**
- Modify: `crates/portable-executable/src/error.rs`
- Modify: `crates/portable-executable/src/header.rs` (tambahkan `EXPORT_DIRECTORY_INDEX = 0`, `TLS_DIRECTORY_INDEX = 9`)
- Modify: `crates/portable-executable/src/lib.rs`
- Create: `crates/portable-executable/src/export.rs`
- Create: `crates/portable-executable/src/tls.rs`

**Interfaces:**
- Consumes: `PortableExecutable`, `DataDirectory`, `RelativeVirtualAddress`, `VirtualAddress`, `reader::*`.
- Produces:
  - `PortableExecutableError` varian baru: `InvalidExportDirectory`, `InvalidTlsDirectory`.
  - `portable_executable::header::{EXPORT_DIRECTORY_INDEX, TLS_DIRECTORY_INDEX}`.
  - `portable_executable::export`:
    - `pub enum ExportTarget<'a> { Rva(RelativeVirtualAddress), Forwarder(&'a str) }`
    - `pub struct ExportedSymbol<'a> { pub ordinal: u32, pub name: Option<&'a str>, pub target: ExportTarget<'a> }`
    - `pub struct ExportTable<'a> { pub dll_name: &'a str, pub ordinal_base: u32, pub symbols: SmallVec<[ExportedSymbol<'a>; 64]> }`
    - `impl<'a> ExportTable<'a> { pub fn find_by_name(&self, name: &str) -> Option<&ExportedSymbol<'a>>; pub fn find_by_ordinal(&self, ordinal: u32) -> Option<&ExportedSymbol<'a>>; }`
    - `PortableExecutable::parse_exports(&self) -> Result<ExportTable<'a>, PortableExecutableError>`
  - `portable_executable::tls`:
    - `#[repr(C)] pub struct TlsDirectory64 { pub start_address_of_raw_data: VirtualAddress, pub end_address_of_raw_data: VirtualAddress, pub address_of_index: VirtualAddress, pub address_of_callbacks: VirtualAddress, pub size_of_zero_fill: u32, pub characteristics: u32 }` (`const` assert `size_of == 40`)
    - `impl TlsDirectory64 { pub fn raw_data_size(&self) -> Result<u64, PortableExecutableError>; }`
    - `PortableExecutable::parse_tls_directory(&self) -> Result<Option<TlsDirectory64>, PortableExecutableError>`

- [ ] **Step 1: Tulis stub dan unit test gagal (RED) untuk `export.rs` dan `tls.rs`**

  Uji di bawah Miri (tanpa `.unwrap()`/`.expect()`):
  - `parse_exports_name_ordinal_and_forwarder_succeeds` *(Review Focus #1)*: PE sintetis dengan 3 ekspor (`ordinal_base = 10`, satu nama biasa `AddNumbers`, satu forwarder `ForwardedAdd -> "plugin_core.AddNumbers"` yang berada di dalam rentang direktori ekspor, satu ekspor ordinal-only `#12`). Verifikasi `find_by_name`, `find_by_ordinal`, dan `ExportTarget::Forwarder`.
  - `parse_exports_missing_directory_returns_empty_table`.
  - `parse_exports_invalid_counts_or_oob_rva_returns_error`: uji `number_of_names > number_of_functions` dan RVA di luar batas.
  - `parse_tls_directory_extracts_valid_fields_and_raw_size` *(Review Focus #3)*: uji `TlsDirectory64` 40 byte dengan `raw_data_size() == Ok(16)`, `size_of_zero_fill == 32`, dan `address_of_callbacks`.
  - `parse_tls_directory_missing_returns_none_and_inverted_range_returns_error`: uji `size == 0 -> Ok(None)`, `size < 40 -> Err(InvalidTlsDirectory)`, dan `end < start -> Err(InvalidTlsDirectory)`.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p portable-executable`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `export.rs` dan `tls.rs`**

  - `export.rs`: validasi header 40 byte (`Characteristics`, `TimeDateStamp`, `Major/Minor`, `Name`, `Base`, `NumberOfFunctions`, `NumberOfNames`, `AddressOfFunctions`, `AddressOfNames`, `AddressOfNameOrdinals`). Deteksi forwarder bila `func_rva >= dir_start && func_rva < dir_end`.
  - `tls.rs`: baca 40 byte dari `rva_to_file_offset(dir.virtual_address)`, validasi `end >= start` saat keduanya non-nol.

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**

  Run: `cargo test -p portable-executable && cargo +nightly miri test -p portable-executable && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/portable-executable/
  git commit -m "feat(portable-executable): add PE32+ export directory, forwarder, and TLS directory parsers"
  ```

---

### Task 2: `windows-runtime` — `ModuleHandle`, `path.rs`, `module_table.rs`, `HandleEntry::File`, dan `BuiltinModuleRegistry`

**Files:**
- Modify: `crates/windows-runtime/src/nt_types.rs`
- Modify: `crates/windows-runtime/src/handle_table.rs`
- Modify: `crates/windows-runtime/src/lib.rs`
- Create: `crates/windows-runtime/src/path.rs`
- Create: `crates/windows-runtime/src/module_table.rs`

**Interfaces:**
- Consumes: `portable_executable::{RelativeVirtualAddress, VirtualAddress, SymbolLookup}`.
- Produces:
  - `nt_types.rs`:
    - `#[repr(transparent)] pub struct ModuleHandle(pub u64)` (`const` assert `size_of == 8`)
    - `pub const MAX_STATIC_TLS_SLOTS: usize = 64;`
    - `#[repr(transparent)] pub struct FileDescriptorRaw(pub i32)` (`const` assert `size_of == 4`)
    - `pub enum FileAccessMode { ReadOnly, WriteOnly, ReadWrite }`
    - `pub enum FileCreationDisposition { CreateNew, CreateAlways, OpenExisting, OpenAlways, TruncateExisting }`
  - `handle_table.rs`: tambah varian `HandleEntry::File(FileDescriptorRaw)`.
  - `path.rs`:
    - `pub enum PathError { UnsupportedDrive, TraversalOutsidePrefix, EmptyPath }`
    - `pub struct RelativePathSegments { pub segments: SmallVec<[SmallVec<[u8; 32]>; 8]> }`
    - `pub fn translate_windows_path(windows_path: &str) -> Result<RelativePathSegments, PathError>`
  - `module_table.rs`:
    - `pub enum ModuleOrigin { BuiltinHost, MappedImage }`
    - `pub enum ModuleInitState { Loading, Attached, Detached }`
    - `pub struct ModuleEntry { pub handle: ModuleHandle, pub canonical_name: SmallVec<[u8; 64]>, pub full_path_utf16: SmallVec<[u16; 128]>, pub image_size: u32, pub ref_count: u32, pub tls_slot_index: Option<u32>, pub origin: ModuleOrigin, pub state: ModuleInitState }`
    - `pub struct ModuleTable` (`new`, `insert`, `find_by_name`, `find_by_handle`, `find_by_address`, `detach_order_reversed`, `remove_by_handle`)
    - `pub type BuiltinSymbolResolver = fn(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>;`
    - `pub struct BuiltinModuleRegistry` (`new`, `register`, `find`, `resolve_symbol`)

- [ ] **Step 1: Tulis stub & unit test gagal (RED) untuk `path.rs` dan `module_table.rs`**

  - `path.rs`:
    - `translate_windows_path_accepts_c_drive_mixed_separators_and_extended_prefix` *(Review Focus #2)*: uji `C:\Dir\Sub\file.dll`, `c:/dir/file.dll`, `\\?\C:\data\out.txt`, dan path relatif `dir\a.txt`.
    - `translate_windows_path_rejects_non_c_drive_and_traversal` *(Review Focus #2)*: uji `D:\game\a.dll` (`UnsupportedDrive`), `C:\foo\..\..\etc\passwd` (`TraversalOutsidePrefix`), dan `""` (`EmptyPath`).
    - `translate_windows_path_normalizes_dot_and_internal_parent_segments`: uji `C:\a\.\b\..\c.txt` → `["a", "c.txt"]`.
  - `module_table.rs`:
    - `module_table_lookup_by_name_handle_and_address_succeeds`: uji lookup case-insensitive (`KERNEL32.DLL` vs `kernel32.dll`), `find_by_address` dalam rentang `[base, base + image_size)`, dan `detach_order_reversed` mengembalikan urutan kebalikan registrasi.
    - `builtin_module_registry_resolves_registered_virtual_module_and_symbol`: daftarkan modul virtual uji, verifikasi lookup lowercase & resolusi simbol tanpa file disk.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p windows-runtime`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `nt_types.rs`, `handle_table.rs`, `path.rs`, dan `module_table.rs`**

  - `path.rs`: strip awalan `\\?\` bila ada; bila memiliki huruf drive `<X>:` terima hanya `c`/`C` selainnya `UnsupportedDrive`; pisah pada `/` dan `\`, abaikan segmen kosong dan `.`, untuk `..` pop jika tidak kosong selainnya `TraversalOutsidePrefix`.
  - `module_table.rs`: simpan `SmallVec<[ModuleEntry; 16]>` di `ModuleTable` dan `SmallVec<[BuiltinModuleEntry; 8]>` di `BuiltinModuleRegistry`.

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**

  Run: `cargo test -p windows-runtime && cargo +nightly miri test -p windows-runtime && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/windows-runtime/
  git commit -m "feat(windows-runtime): add ModuleHandle, Windows path translator, ModuleTable, and BuiltinModuleRegistry"
  ```

---

### Task 3: `windows-runtime` — Perluasan `SymbolRegistry` Wave 1A (`kernel32.dll` + `msvcrt.dll`)

**Files:**
- Modify: `crates/windows-runtime/src/symbol_registry.rs`
- Modify: `crates/windows-runtime/src/lib.rs` (bila perlu re-export)

**Interfaces:**
- Consumes: `SymbolEntry`, `SymbolId`, `SymbolRegistry` dari Milestone 0.
- Produces:
  - Perluasan `SymbolId` & `MILESTONE_ZERO_SYMBOLS` → `RUNTIME_SYMBOLS` (tetap pertahankan alias/konstanta publik kompatibel bila perlu tanpa `dead_code`):
    - **Modul & DLL (`kernel32.dll`):** `LoadLibraryA`, `LoadLibraryW`, `FreeLibrary`, `GetModuleHandleA`, `GetModuleHandleW`, `GetModuleHandleExA`, `GetModuleHandleExW`, `GetProcAddress`, `GetModuleFileNameW`.
    - **FLS (`kernel32.dll`):** `FlsAlloc`, `FlsGetValue`, `FlsSetValue`, `FlsFree`.
    - **Waktu, ANSI & Env (`kernel32.dll`):** `QueryPerformanceCounter`, `QueryPerformanceFrequency`, `Sleep`, `GetTickCount64`, `GetEnvironmentVariableW`, `MultiByteToWideChar`.
    - **Filesystem (`kernel32.dll`):** `CreateFileA`, `CreateFileW`, `ReadFile`, `SetFilePointerEx`, `GetFileSizeEx`, `CreateDirectoryW`, `FlushFileBuffers`.
    - **Subset `msvcrt.dll` (17 fungsi teruji fixture):** `malloc`, `calloc`, `realloc`, `free`, `_aligned_malloc`, `_aligned_free`, `fopen`, `_wfopen`, `fread`, `fwrite`, `fflush`, `fclose`, `_fstat64`, `_initterm`, `_lock`, `_unlock`, `_errno`, `_wcsicmp`, `abort` (19 simbol).
  - Forwarding tambahan `api-ms-win-crt-*` → `msvcrt.dll` hanya bila diuji oleh unit test & fixture.

- [ ] **Step 1: Perbarui unit test `symbol_registry.rs` untuk memverifikasi seluruh simbol `kernel32.dll` & `msvcrt.dll` Wave 1A (RED)**

  - `symbol_registry_resolves_wave_one_a_kernel32_and_msvcrt_symbols`: cek seluruh simbol `kernel32.dll` (M0 + Wave 1A) dan seluruh 19 simbol `msvcrt.dll`.
  - `symbol_registry_keeps_msvcrt_and_kernel32_namespaces_distinct`: pastikan `kernel32.dll!malloc == None` dan `msvcrt.dll!CreateFileW == None`.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p windows-runtime`
  Expected: FAIL karena varian baru belum ada.

- [ ] **Step 3: Implementasikan perluasan `SymbolId`, tabel `RUNTIME_SYMBOLS`, dan update `audit_imports`**

  Pastikan `windows_runtime::symbol_registry::MILESTONE_ZERO_SYMBOLS` diperbarui atau diganti `ALL_REGISTERED_SYMBOLS` dan unit test di `linux-host/src/win64_api.rs` tetap tersinkron saat Task 6 (di commit Task 3, pastikan `cargo test --workspace` tetap hijau!).

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**

  Run: `cargo test -p portable-executable -p windows-runtime && cargo +nightly miri test -p portable-executable -p windows-runtime && cargo clippy -p portable-executable -p windows-runtime --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/windows-runtime/
  git commit -m "feat(windows-runtime): register Wave 1A kernel32 and msvcrt symbols"
  ```

---

### Task 4: `linux-host` — Syscall File/Dir/Time & Modul `filesystem.rs` Case-Insensitive

**Files:**
- Modify: `crates/linux-host/src/syscall.rs`
- Create: `crates/linux-host/src/filesystem.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `windows_runtime::path::{translate_windows_path, RelativePathSegments}`, `FileDescriptor`, `Errno`.
- Produces:
  - `linux_host::syscall`:
    - `SYS_LSEEK = 8`, `SYS_NANOSLEEP = 35`, `SYS_FTRUNCATE = 77`, `SYS_GETDENTS64 = 217`, `SYS_MKDIRAT = 258`
    - Flag `O_CREAT = 0x40`, `O_TRUNC = 0x200`, `O_EXCL = 0x80`, `O_DIRECTORY = 0x1_0000`
    - Konstanta `SEEK_SET = 0`, `SEEK_CUR = 1`, `SEEK_END = 2`
    - `sys_lseek(fd: FileDescriptor, offset: i64, whence: i32) -> Result<u64, Errno>`
    - `sys_mkdirat(dirfd: FileDescriptor, path_nul: &[u8], mode: u32) -> Result<(), Errno>`
    - `sys_ftruncate(fd: FileDescriptor, length: i64) -> Result<(), Errno>`
    - `sys_nanosleep(duration_ns: u64) -> Result<(), Errno>`
    - `sys_getdents64(fd: FileDescriptor, buf: &mut [u8]) -> Result<usize, Errno>`
  - `linux_host::filesystem::HostFilesystem`:
    - `pub fn new(prefix_root: &[u8]) -> Self`
    - `pub fn resolve_existing_path(&self, windows_path: &str) -> Result<SmallVec<[u8; 256]>, HostError>`
    - `pub fn resolve_path_for_create(&self, windows_path: &str) -> Result<SmallVec<[u8; 256]>, HostError>`
    - `pub fn open_file(&self, windows_path: &str, access: FileAccessMode, disposition: FileCreationDisposition) -> Result<FileDescriptor, HostError>`
    - `pub fn create_directory(&self, windows_path: &str) -> Result<(), HostError>`

- [ ] **Step 1: Tulis unit test di `syscall.rs` dan `filesystem.rs` (RED)**

  - `syscall_lseek_ftruncate_mkdirat_nanosleep_and_getdents64_succeed`: buat direktori temp di `/tmp`, buat file, tulis, `sys_lseek`, `sys_ftruncate`, `sys_getdents64` memverifikasi nama entri ditemukan, `sys_nanosleep(1_000_000)` (1 ms), bersihkan file & dir.
  - `filesystem_resolves_case_insensitive_nested_path_and_creates_directory` *(Review Focus #2)*: buat `/tmp/win_fs_test/SubDir/Hello.TXT`, buka lewat `C:\subdir\hello.txt` (lowercase!), tulis & baca balik, lalu bersihkan.
  - `filesystem_rejects_traversal_and_non_c_drive` *(Review Focus #2)*: pastikan `C:\..\etc\passwd` dan `D:\file.txt` ditolak.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p linux-host`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan syscall baru & `filesystem.rs`**

  Gunakan `sys_getdents64` dengan buffer stack `[u8; 4096]` untuk mencocokkan nama direktori/file secara ASCII case-insensitive dan pastikan setiap fd direktori ditutup sebelum kembali.

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**

  Run: `cargo test -p linux-host && cargo clippy -p linux-host --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/syscall.rs crates/linux-host/src/filesystem.rs crates/linux-host/src/lib.rs
  git commit -m "feat(linux-host): add file/dir/time syscalls and case-insensitive prefix filesystem"
  ```

---

### Task 5: `linux-host` — Static TLS (`gs:[0x58]`), FLS, dan Multi-DLL `module_loader.rs` + `BuiltinModuleRegistry`

**Files:**
- Modify: `crates/linux-host/src/thread_context.rs`
- Create: `crates/linux-host/src/module_loader.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `portable_executable::{PortableExecutable, ExportTable, ExportTarget, TlsDirectory64, apply_relocations}`, `windows_runtime::{ModuleHandle, MAX_STATIC_TLS_SLOTS, ModuleTable, BuiltinModuleRegistry, ModuleOrigin, ModuleInitState}`, `HostFilesystem`.
- Produces:
  - `ThreadContext`:
    - Array pre-sized `static_tls_ptrs: [*mut u8; MAX_STATIC_TLS_SLOTS]` yang alamatnya dipasang ke `teb.thread_local_storage_pointer` (`gs:[0x58]`), serta `allocate_static_tls_block(slot: u32, template: &[u8], zero_fill: usize) -> Result<NonNull<u8>, HostError>`.
    - Slot FLS 64-entri (`fls_alloc(callback)`, `fls_get_value`, `fls_set_value`, `fls_free`, `run_fls_destructors`).
  - `linux_host::module_loader`:
    - `pub enum DllCallReason { ProcessDetach = 0, ProcessAttach = 1, ThreadAttach = 2, ThreadDetach = 3 }`
    - `pub struct ModuleLoader` (`new`, `builtins_mut`, `modules`, `modules_mut`, `register_main_executable`, `load_library`, `get_module_handle_by_name`, `get_module_handle_by_address`, `get_proc_address`, `get_module_file_name_w`, `free_library`, `detach_all_modules`)
    - Unit test `host_virtual_probe.dll` di `#[cfg(test)] mod tests` pada `module_loader.rs` (membuktikan `LoadLibraryA` + `GetProcAddress` resolve modul virtual host tanpa file di disk, sementara binary release `win64-runner` tetap bersih!).

- [ ] **Step 1: Tulis unit test gagal (RED) untuk Static TLS/FLS dan `ModuleLoader`**

  - `thread_context_static_tls_materializes_template_and_zero_fill_at_gs_58` *(Review Focus #3)*.
  - `thread_context_fls_alloc_set_get_and_free_invokes_destructor`.
  - `module_loader_resolves_builtin_virtual_module_without_disk_file`: daftarkan `host_virtual_probe.dll` via `builtins_mut().register(...)`, panggil `load_library("HOST_VIRTUAL_PROBE.DLL")` dan `get_proc_address(h, Name("ProbePing"))` → mengembalikan alamat fungsi yang terdaftar.
  - `module_loader_rejects_forwarder_cycle_without_infinite_recursion` *(Review Focus #1)*.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p linux-host`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan Static TLS/FLS di `thread_context.rs` dan `module_loader.rs`**

  - `module_loader.rs`:
    - Resolusi nama DLL: cek `BuiltinModuleRegistry` lebih dulu → cek `ModuleTable` (sudah termuat, increment `ref_count`) → cari di `HostFilesystem` (case-insensitive di prefix atau direktori `.exe`).
    - Untuk DLL di disk: parse PE32+, validasi layout, `mmap`, salin header/section, relokasi `DIR64`, siapkan Static TLS bila ada (`address_of_index` + `allocate_static_tls_block` + daftar callback), muat dependensi impor secara rekursif (dengan status `Loading` untuk mencegah siklus!), tambal IAT, `mprotect` W^X, lalu jalankan TLS callback & `DllMain(DLL_PROCESS_ATTACH)`.
    - `get_proc_address`: dukung `SymbolLookup::Name` & `Ordinal`, tangani `ExportTarget::Forwarder("dll.sym" | "dll.#ord")` dengan batas kedalaman `MAX_FORWARD_DEPTH = 16`.

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**

  Run: `cargo test -p linux-host && cargo clippy -p linux-host --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/thread_context.rs crates/linux-host/src/module_loader.rs crates/linux-host/src/lib.rs
  git commit -m "feat(linux-host): add Static TLS gs:[0x58], FLS, and multi-DLL loader with BuiltinModuleRegistry"
  ```

---

### Task 6: `linux-host` — Handler `kernel32.dll` Wave 1A, `msvcrt_api.rs`, dan Integrasi `image_loader.rs`

**Files:**
- Create: `crates/linux-host/src/msvcrt_api.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/image_loader.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `SymbolId` (Task 3), `HostFilesystem` (Task 4), `ModuleLoader` & Static TLS/FLS (Task 5).
- Produces:
  - `msvcrt_api::handler_address(id: SymbolId) -> Option<VirtualAddress>` melayani seluruh 19 simbol `msvcrt.dll` Wave 1A (`malloc`, `calloc`, `realloc`, `free`, `_aligned_malloc`, `_aligned_free`, `fopen`, `_wfopen`, `fread`, `fwrite`, `fflush`, `fclose`, `_fstat64`, `_initterm`, `_lock`, `_unlock`, `_errno`, `_wcsicmp`, `abort`).
  - `win64_api::handler_address(id: SymbolId) -> VirtualAddress` melayani seluruh simbol M0 + Wave 1A `kernel32.dll` & `msvcrt.dll` (dan mendaftarkan keduanya ke `BuiltinModuleRegistry` di `ModuleLoader`).
  - `image_loader::load_and_run_executable(pe_bytes: &[u8], prefix_dir: &[u8], trace_mode: SymbolTraceMode) -> Result<i32, HostError>` (menjalankan `detach_all_modules()` pada exit path maupun `ExitProcess`).

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `msvcrt_api.rs` & perluasan `win64_api.rs`**

  - `msvcrt_aligned_malloc_and_free_honors_sixty_four_byte_alignment` *(Review Focus #5)*.
  - `msvcrt_wcsicmp_compares_ascii_case_insensitively`.
  - `win64_api_handler_address_covers_all_registered_wave_one_a_symbols_uniquely`.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p linux-host`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `msvcrt_api.rs`, perluas `win64_api.rs`, dan perbarui `image_loader.rs`**

  - `msvcrt_api.rs`:
    - `#[repr(C)] struct MsvcrtStat64` fixed-width dengan `const` assertion ukuran/offset `st_size` sesuai ABI `_stat64` Windows x64 (`48` byte / `st_size` di offset `24`, total `56` byte — verifikasi `offset_of!`!).
    - `FILE*` wrapper minimal menyimpan `FileDescriptor` + status error + EOF flag dalam `SmallVec<[MsvcrtFile; 16]>` di `RuntimeState`.
    - `_aligned_malloc`/`_aligned_free` menyimpan metadata pointer dasar (`NonNull<u8>` + `Layout`) dengan strict provenance (nol round-trip `usize -> *mut u8`).
    - `_errno()` mengembalikan pointer ke `last_crt_errno: i32` di `RuntimeState`.
    - `_initterm(start, end)` memanggil setiap pointer fungsi non-null bertipe `extern "win64" fn()` di antara `[start, end)`.
  - `win64_api.rs`:
    - `WriteFile` & `ReadFile` mendukung `HandleEntry::File(fd)` selain pseudo-handle konsol (tetap menolak `WriteFile` ke `STD_INPUT_HANDLE`!).
    - `CreateFileA/W`, `SetFilePointerEx`, `GetFileSizeEx`, `CreateDirectoryW`, `FlushFileBuffers`, `CloseHandle` terhubung ke `HostFilesystem` & `sys_close`.
    - `LoadLibraryA/W`, `FreeLibrary`, `GetModuleHandleA/W/ExA/ExW`, `GetProcAddress`, `GetModuleFileNameW` terhubung ke `ModuleLoader`.
    - `FlsAlloc`/`FlsGetValue`/`FlsSetValue`/`FlsFree` terhubung ke `ThreadContext`.
    - `QueryPerformanceCounter`/`Frequency` memakai `sys_clock_gettime_monotonic_ns` (`Frequency = 1_000_000_000`); `Sleep` memakai `sys_nanosleep`; `GetTickCount64` = `ns / 1_000_000`.
    - `GetEnvironmentVariableW` mengembalikan `0` + `ERROR_ENVVAR_NOT_FOUND` (203) untuk variabel tak dikenal; `MultiByteToWideChar` mendukung UTF-8/ASCII (`CP_UTF8`/`CP_ACP`).
  - `image_loader.rs`:
    - Memetakan executable utama melalui `ModuleLoader`, mendaftarkan builtin `kernel32.dll` + `msvcrt.dll`, mematerialisasi Static TLS executable utama bila ada, memanggil TLS callback `DLL_PROCESS_ATTACH`, lalu melompat ke entry point.
    - Saat `ExitProcess` atau return normal, jalankan `detach_all_modules()` (urutan terbalik) dan `run_fls_destructors()`.

- [ ] **Step 4: Verifikasi unit test, Miri (crate inti), dan Clippy (GREEN)**

  Run: `cargo test --workspace && cargo +nightly miri test -p portable-executable -p windows-runtime && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/
  git commit -m "feat(linux-host): add Wave 1A kernel32/msvcrt handlers and integrate ModuleLoader"
  ```

---

### Task 7: `executable-runner` (`--prefix <dir>`), 2 Fixture Wave 1A (`fixtures/windows-m1/`), dan Audit Final Wave 1A

**Files:**
- Modify: `crates/executable-runner/src/cli.rs`
- Modify: `crates/executable-runner/src/main.rs`
- Modify: `crates/executable-runner/tests/end_to_end.rs`
- Create: `fixtures/windows-m1/build_fixtures.sh`
- Create: `fixtures/windows-m1/kernel32_m1.def`
- Create: `fixtures/windows-m1/msvcrt_m1.def`
- Create: `fixtures/windows-m1/plugin_core.def` & `plugin_core.c`
- Create: `fixtures/windows-m1/plugin_forwarder.def` & `plugin_forwarder.c`
- Create: `fixtures/windows-m1/module_loader_test.c`
- Create: `fixtures/windows-m1/crt_fs_tls_test.c`

**Interfaces:**
- Consumes: `load_and_run_executable(pe_bytes, prefix_dir, trace_mode)` dari Task 6.
- Produces:
  - CLI `win64-runner run [--trace-symbols] [--prefix <dir>] <path.exe>` (default prefix = direktori induk `<path.exe>`).
  - Fixture Wave 1A:
    - `plugin_core.dll` (mengekspor `AddNumbers` by name & `#2` by ordinal, punya `DllMain` mencatat `DLL_PROCESS_ATTACH`/`DETACH`).
    - `plugin_forwarder.dll` (mengekspor `ForwardedAdd` → `plugin_core.AddNumbers`).
    - `module_loader_test.exe` (menguji `LoadLibraryA/W`, `GetModuleHandleA/ExA/W` `FROM_ADDRESS`, `GetProcAddress` nama/ordinal/forwarder, `GetModuleFileNameW`, `FreeLibrary`, dan `DllMain`).
    - `crt_fs_tls_test.exe` (menguji `.tls` + `gs:[0x58]` + callback, `Fls*` + destructor, QPC/QPF/`Sleep`/`GetTickCount64`, `MultiByteToWideChar`, `GetEnvironmentVariableW`, `CreateDirectoryW`/`CreateFileA`/`CreateFileW`/`WriteFile`/`SetFilePointerEx`/`GetFileSizeEx`/`ReadFile`/`FlushFileBuffers` case-insensitive, serta seluruh 19 simbol `msvcrt.dll`).

- [ ] **Step 1: Perbarui `cli.rs` & `main.rs` (dukung `--prefix <dir>`, tolak flag duplikat)**

  Tambahkan `prefix_nul: Option<&'a [u8]>` di `Command::Run`, pastikan flag `--trace-symbols` atau `--prefix` yang duplikat mengembalikan `Err(USAGE_TEXT)`. Jika `prefix_nul` tidak diisi, ekstrak direktori induk dari `path_nul` (atau `b".\0"` bila tidak ada `/`).

- [ ] **Step 2: Buat seluruh file fixture Wave 1A di `fixtures/windows-m1/` dan `build_fixtures.sh`**

  Bangun memakai `llvm-dlltool`, `clang --target=x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2`, dan `lld-link` (`/dll` untuk kedua `.dll`, `/subsystem:console /dynamicbase /highentropyva:no` untuk kedua `.exe`).

- [ ] **Step 3: Tambahkan integration test Wave 1A di `crates/executable-runner/tests/end_to_end.rs`**

  - `win64_runner_run_module_loader_test_exercises_dlls_forwarders_and_dllmain`
  - `win64_runner_run_crt_fs_tls_test_exercises_tls_fls_fs_time_and_msvcrt`
  - `win64_runner_rejects_duplicate_trace_symbols_flag`

- [ ] **Step 4: Jalankan seluruh gerbang verifikasi Wave 1A**

  Run:
  ```bash
  bash fixtures/windows-hello/build_fixtures.sh && \
  bash fixtures/windows-m1/build_fixtures.sh && \
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings && \
  ( ! grep -rnE '#!?\[allow\(' crates/ ) && \
  ( ! grep -rnE '\.(unwrap|expect)\(' crates/ ) && \
  for f in $(find crates -name '*.rs'); do head -n 1 "$f" | grep -Fxq '// Copyright (c) budicuy by dolphin developer 2026' || { echo "MISSING HEADER: $f"; exit 1; }; done
  ```
  Expected: semua test M0 + Wave 1A PASS, Miri PASS 0 UB/leak, Clippy 0 warning, audit statis bersih.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/executable-runner/ fixtures/windows-m1/
  git commit -m "feat(m1-wave1a): add --prefix CLI, Wave 1A PE64/DLL fixtures, and end-to-end verification"
  ```
