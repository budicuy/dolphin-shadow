# Dolphin-Shadow Milestone 0 — Rencana Implementasi Runtime Portable Executable Pure Rust `no_std` & Debugger Simbol

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Membangun fondasi workspace 4-crate pure Rust `#![no_std]` (`win64-runner`) di `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` yang dapat menginspeksi dan mengeksekusi 3 fixture PE32+ Windows 64-bit asli (`hello_minimal.exe`, `hello_missing.exe`, `hello_runtime.exe`) dengan dukungan `/dev/ntsync` nyata, trap simbol hilang berizin `RX`, verifikasi Miri penuh pada crate inti, nol `dead_code`, dan nol `#[allow(clippy::...)]`.

**Architecture:** Empat crate searah (DAG): `portable-executable` (parser PE32+, relokasi `DIR64`, parser import, 100% Miri-pure) -> `windows-runtime` (tipe NT, UTF-16LE/UTF-8 berbasis `SmallVec`, `HandleTable`, trait `NtSyncBackend`, `SymbolRegistry` + forwarding `api-ms-win-core-*`, 100% Miri-pure) -> `linux-host` (raw syscall Linux x86-64 tanpa `libc`, `MmapAllocator`, driver `/dev/ntsync`, TEB/PEB + `arch_prctl(ARCH_SET_GS)`, halaman trap thunk `RX` 16 byte ber-tabel lompat RIP-relatif, loader PE + W^X `mprotect`, dan 24 handler `extern "win64"`) -> `executable-runner` (binary Linux `#![no_std]` `#![no_main]` `win64-runner` ber-entry `_start` dengan subcommand `inspect` dan `run [--trace-symbols]`).

**Tech Stack:** Rust `edition = "2024"` (`rustc 1.100.1` stable, `rustc 1.103.0-nightly` + `miri`), `smallvec = { version = "1.16", default-features = false }`, Linux x86-64 raw syscalls + `/dev/ntsync` UAPI (`<linux/ntsync.h>`), `clang` + `llvm-dlltool` + `lld-link` untuk membangun fixture PE32+ freestanding langsung di Linux.

**Spec:** `docs/superpowers/specs/2026-12-29-foundation-hello-exe-design.md`

---

## Global Constraints

- **Isolasi Workspace:** Seluruh kerja berada di `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`; dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`.
- **Header Copyright Wajib:** Setiap file `.rs` wajib diawali baris pertama persis `// Copyright (c) budicuy by dolphin developer 2026`.
- **Penamaan & Larangan Branding:** Nol kemunculan kata `dolphin` atau `shadow` (case-insensitive) di nama crate, modul, tipe, fungsi, variabel, nama binary, `Cargo.toml`, maupun output CLI (pengecualian tunggal: nama folder root `Dolphin-Shadow` dan header copyright resmi). Gunakan nama deskriptif lengkap tanpa singkatan kriptik (`ntsync` diizinkan sebagai nama resmi driver kernel Linux).
- **Nol `#[allow(...)]` & Nol `dead_code`:** `[workspace.lints.rust]` menegakkan `warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`; `[workspace.lints.clippy]` menegakkan `all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`. File root `clippy.toml` menetapkan `too-many-arguments-threshold = 12`. Dilarang memakai `#[allow(clippy::...)]`, `#[allow(dead_code)]`, `#![allow(...)]`, `.unwrap()`, atau `.expect()` di kode produksi maupun test.
- **Pure `#![no_std]` & Minimal Heap:** Semua crate runtime adalah `#![no_std]` tanpa `std` maupun `libc` pada target non-test (integration test di `tests/*.rs` boleh memakai `std` untuk menjalankan binary `win64-runner` dan memeriksa stdout/stderr/exit code). Gunakan `smallvec` inline-first sebelum spill ke `MmapAllocator`.
- **NTSync-Only & Wayland-Only:** Sinkronisasi kernel hanya lewat `/dev/ntsync` (gagal tegas bila tidak tersedia; nol Fsync/Esync). Nol stub Wayland kosong dan nol X11 di Milestone 0.
- **Standar Komentar Linux Kernel-Doc & `// SAFETY:`:** Setiap item publik dan fungsi internal non-trivial wajib memiliki doc-comment terstruktur ala Linux kernel-doc (`/// nama - ringkasan`, `# Parameters`, `# Returns`, `# Errors`, `# Context`). Setiap blok `unsafe` wajib diawali `// SAFETY:` tepat di atasnya.
- **Disiplin Tipe Data & ABI:**
  1. **Newtype Domain (`#[repr(transparent)]`):** Gunakan `RelativeVirtualAddress(u32)`, `FileOffset(usize)`, `VirtualAddress(u64)`, `Handle(u64)`, `NtStatus(u32)`, `Win32Error(u32)`, `FileDescriptor(i32)`, `NtSyncObjectId(u32)` antar-domain — jangan oper integer mentah yang berisiko tertukar.
  2. **Fixed-Width di Batas Biner & ABI:** Semua struct `#[repr(C)]` PE32+, TEB/PEB, argumen `ioctl /dev/ntsync`, `LinuxStat`, dan semua fungsi `extern "win64"` wajib memakai tipe fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, nol `usize`/`isize`) disertai compile-time `const _: () = assert!(size_of::<T>() == ...)` dan `offset_of!`.
  3. **Enum Pengganti `bool` Berderet:** API internal Rust memakai `EventResetMode`, `InitialEventState`, `EventSignalState`, dan `SymbolTraceMode` (konversi `i32`/`u32` Win32 hanya di lapisan tipis `extern "win64"`).
  4. **Konversi & Aritmetika Aman:** Gunakan `TryFrom`, `from_le_bytes`/`to_le_bytes`, serta `checked_add`/`checked_sub`/`checked_mul` (hindari cast `as` yang memotong bit atau menghilangkan tanda pada data input/PE).
  5. **Ramah Miri & Strict Provenance:** Gunakan `NonNull<T>` / `NonZero*` bila nilai nol tidak valid, jaga *strict provenance* (`byte_add`/`byte_sub`/`align_offset`/`addr`, nol round-trip `ptr as usize as *mut T`), utamakan `[T; N]`/`SmallVec<[T; N]>`, dan jangan tambahkan lint `clippy::pedantic` yang memaksa `#[allow(...)]`.
- **Standar Unit Test Ketat:** Wajib TDD, 3 jalur (happy path, boundary/edge termasuk inline & spill `SmallVec`, error path/malformed input), penamaan `<komponen>_<skenario>_<hasil_diharapkan>`, deterministik, terisolasi, dan semua unit test di `portable-executable` & `windows-runtime` wajib lulus `cargo +nightly miri test`.

## Review Focus

1. **Unpaired UTF-16 surrogate & spill kapasitas inline `SmallVec` pada `WriteConsoleW` / konverter Unicode:** Input UTF-16LE dengan unpaired high/low surrogate atau panjang > 128 code units harus mengganti surrogate rusak dengan `U+FFFD` dan spill ke heap tanpa panic atau truncasi diam-diam -> dikunci di **Task 3**.
2. **Integer overflow RVA/ukuran atau relokasi paksa ketika `ImageBase` tidak tersedia:** Binary PE dengan `rva + size` overflow `u32`, blok `.reloc` terpotong, atau `mmap` di alamat berbeda dari `ImageBase` harus ditolak bersih (`OutOfBounds`/`IntegerOverflow`) saat parsing dan direlokasi akurat (`DIR64`) saat loading -> dikunci di **Task 2** dan **Task 6**.
3. **Import by ordinal, nama DLL huruf campur (`KERNEL32.DLL` / `Api-Ms-Win-Core-*`), dan jarak PIE `.text` vs `mmap` trap page > 2 GiB:** Registry harus menormalisasi lowercase + forwarding `api-ms-win-core-*`, laporan harus mencetak `#<ordinal>` untuk import ordinal, dan stub trap 16 byte harus melompat melalui slot pointer 64-bit RIP-relatif (`jmp qword ptr [rip + rel32]` ke `[page_base + 0]`) agar bebas overflow `rel32` -> dikunci di **Task 2**, **Task 4**, dan **Task 6**.
4. **Double `CloseHandle`, `CloseHandle` pada pseudo-handle konsol, dan `WaitForSingleObject` timeout `0` / finite pada event unsignaled:** Penutupan pseudo-handle tidak boleh merusak stdout, double-close harus mengembalikan `FALSE` + `ERROR_INVALID_HANDLE`, dan wait unsignaled harus mengembalikan `WAIT_TIMEOUT` (`0x102`) tanpa menggantung -> dikunci di **Task 3**, **Task 5**, dan **Task 6**.
5. **Input CLI tidak valid, file bukan PE64 (ELF / PE32 32-bit / terpotong), dan kebocoran link `libc` pada binary `win64-runner`:** `win64-runner` harus mengeluarkan diagnostik jelas ke `stderr` dengan exit code non-nol tanpa segfault, dan `readelf -d` harus membuktikan nol ketergantungan `libc.so` / `libstd` -> dikunci di **Task 7** dan **Task 8**.

---

## Peta Struktur File

```text
/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/
├── .gitignore
├── AGENTS.md
├── Cargo.toml
├── clippy.toml
├── crates/
│   ├── portable-executable/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs          # Re-export API publik & modul
│   │       ├── types.rs        # Newtype #[repr(transparent)] RelativeVirtualAddress, FileOffset, VirtualAddress
│   │       ├── error.rs        # Enum PortableExecutableError
│   │       ├── reader.rs       # Pembaca little-endian aman & checked arithmetic
│   │       ├── header.rs       # Parser DOS/COFF/Optional PE32+, SectionHeader, RVA->offset
│   │       ├── relocation.rs   # apply_relocations (IMAGE_REL_BASED_ABSOLUTE & DIR64)
│   │       └── import.rs       # Parser Import Directory (nama, ordinal, lowercase DLL)
│   ├── windows-runtime/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs          # Re-export API publik & modul
│   │       ├── nt_types.rs     # NtStatus, Handle, Win32Error, konstanta WAIT_*
│   │       ├── unicode.rs      # utf16le_to_utf8 & utf8_to_utf16le berbasis SmallVec
│   │       ├── ntsync.rs       # Trait NtSyncBackend, NtSyncObjectId, MockNtSyncBackend (test)
│   │       ├── handle_table.rs # HandleTable berbasis SmallVec + generasi anti-aliasing
│   │       ├── symbol_registry.rs # SymbolId (24 simbol M0), SymbolRegistry, forwarding api-ms-win-core-*
│   │       └── diagnostics.rs  # Formatter zero-std untuk inspect, [CALL], dan [MISSING]
│   ├── linux-host/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs          # Re-export API publik & HostError
│   │       ├── syscall.rs      # Raw Linux x86-64 inline-asm syscalls, FileDescriptor & Errno
│   │       ├── allocator.rs    # MmapAllocator (GlobalAlloc tanpa libc)
│   │       ├── ntsync_device.rs# LinuxNtSyncDevice (/dev/ntsync ioctl UAPI)
│   │       ├── thread_context.rs# TEB/PEB #[repr(C)], arch_prctl(ARCH_SET_GS), TLS bitmap
│   │       ├── trap_thunk.rs   # Halaman RX 16-byte stubs + naked common_trap_stub
│   │       ├── win64_api.rs    # 24 handler extern "win64", runtime context, --trace-symbols
│   │       └── image_loader.rs # Mapper PE, relokasi, IAT patching, W^X mprotect, run/inspect
│   └── executable-runner/
│       ├── Cargo.toml          # [[bin]] name = "win64-runner", test = false
│       ├── build.rs            # rustc-link-arg-bin=win64-runner=-nostartfiles/-nostdlib
│       ├── src/
│       │   ├── main.rs         # #![no_std] #![no_main], _start, global_allocator, panic_handler
│       │   ├── cli.rs          # Parser argumen inspect / run [--trace-symbols]
│       │   └── memory_intrinsics.rs # memcpy, memmove, memset, memcmp, bcmp untuk -nostdlib
│       └── tests/
│           └── end_to_end.rs   # Integration test nyata terhadap 3 fixture PE64 & readelf check
└── fixtures/
    └── windows-hello/
        ├── build_fixtures.sh   # Skrip reproducible llvm-dlltool + clang + lld-link
        ├── kernel32_minimal.def
        ├── api_ms_win_core.def
        ├── hello_minimal.c
        ├── hello_missing.c
        └── hello_runtime.c
```

---

### Task 1: Scaffolding Workspace, `AGENTS.md`, dan `portable-executable` (Header PE32+ & Section)

**Files:**
- Create: `.gitignore`
- Create: `AGENTS.md`
- Create: `Cargo.toml`
- Create: `clippy.toml`
- Create: `crates/portable-executable/Cargo.toml`
- Create: `crates/portable-executable/src/lib.rs`
- Create: `crates/portable-executable/src/types.rs`
- Create: `crates/portable-executable/src/error.rs`
- Create: `crates/portable-executable/src/reader.rs`
- Create: `crates/portable-executable/src/header.rs`

**Interfaces:**
- Consumes: `smallvec = { version = "1.16", default-features = false }`
- Produces:
  - `portable_executable::types`:
    - `#[repr(transparent)] pub struct RelativeVirtualAddress(u32)` (`new`, `as_u32`, `checked_add_u32`, `checked_sub`) + `const _: () = assert!(core::mem::size_of::<RelativeVirtualAddress>() == 4)`
    - `#[repr(transparent)] pub struct FileOffset(usize)` (`new`, `as_usize`, `checked_add`)
    - `#[repr(transparent)] pub struct VirtualAddress(u64)` (`new`, `as_u64`, `to_le_bytes`, `checked_add_u64`, `wrapping_add_signed`) + `const _: () = assert!(core::mem::size_of::<VirtualAddress>() == 8)`
  - `portable_executable::PortableExecutableError` (enum error: `InvalidDosSignature`, `InvalidPeSignature`, `UnsupportedMachine(u16)`, `UnsupportedOptionalMagic(u16)`, `TruncatedHeader`, `OutOfBounds`, `IntegerOverflow`, `InvalidAlignment`, ditambah varian relokasi/import di Task 2)
  - `#[repr(C)] pub struct DataDirectory { pub virtual_address: RelativeVirtualAddress, pub size: u32 }` (`const` assert `size_of == 8`)
  - `portable_executable::IMPORT_DIRECTORY_INDEX: usize = 1`, `portable_executable::BASE_RELOCATION_DIRECTORY_INDEX: usize = 5`
  - `#[repr(C)] pub struct SectionHeader { pub name: [u8; 8], pub virtual_size: u32, pub virtual_address: RelativeVirtualAddress, pub size_of_raw_data: u32, pub pointer_to_raw_data: u32, pub characteristics: u32 }` (`const` assert `size_of == 28`) beserta konstanta `IMAGE_SCN_MEM_EXECUTE = 0x2000_0000`, `IMAGE_SCN_MEM_READ = 0x4000_0000`, `IMAGE_SCN_MEM_WRITE = 0x8000_0000`
  - `portable_executable::PortableExecutable<'a>`:
    - `pub fn parse(bytes: &'a [u8]) -> Result<Self, PortableExecutableError>`
    - `pub fn image_base(&self) -> VirtualAddress`
    - `pub fn size_of_image(&self) -> u32`
    - `pub fn size_of_headers(&self) -> u32`
    - `pub fn entry_point_rva(&self) -> RelativeVirtualAddress`
    - `pub fn section_alignment(&self) -> core::num::NonZeroU32`
    - `pub fn subsystem(&self) -> u16`
    - `pub fn sections(&self) -> &[SectionHeader]`
    - `pub fn data_directory(&self, index: usize) -> Option<DataDirectory>`
    - `pub fn rva_to_file_offset(&self, rva: RelativeVirtualAddress) -> Result<FileOffset, PortableExecutableError>`
    - `pub fn validate_image_layout(&self) -> Result<(), PortableExecutableError>`
    - `pub fn raw_bytes(&self) -> &'a [u8]`

- [ ] **Step 1: Inisialisasi git repo & buat file konfigurasi root (`.gitignore`, `AGENTS.md`, `Cargo.toml`, `clippy.toml`)**

  Inisialisasi git di `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow` (`git init -b main`).
  - `.gitignore`: abaikan `/target`, `fixtures/windows-hello/build/`, `*.exe`, `*.lib`, `*.obj`.
  - `AGENTS.md`: kodifikasi lengkap seluruh 7 aturan dari Bagian 6 spesifikasi desain (penamaan tanpa `dolphin`/`shadow`, header copyright `// Copyright (c) budicuy by dolphin developer 2026`, nol `#[allow(...)]`/`dead_code`/`.unwrap()`/`.expect()`, gerbang Miri, standar komentar Linux kernel-doc + `// SAFETY:`, standar unit test 3 jalur + pola `<komponen>_<skenario>_<hasil_diharapkan>`, **Disiplin Tipe Data & ABI** 5 poin lengkap, disiplin NTSync-only & Wayland-only, serta larangan menyentuh `dolphin-proton`).
  - `clippy.toml`:
    ```toml
    too-many-arguments-threshold = 12
    ```
  - Root `Cargo.toml`: `resolver = "2"`, `members = ["crates/portable-executable"]` (crate lain ditambahkan saat task-nya dibuat agar `cargo test --workspace` selalu hijau di setiap commit), `[workspace.package]` (`edition = "2024"`, `version = "0.1.0"`, `publish = false`), `[workspace.dependencies]` (`smallvec = { version = "1.16", default-features = false }`), `[workspace.lints.rust]` (`warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`), `[workspace.lints.clippy]` (`all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`), dan `[profile.dev]` / `[profile.release]` dengan `panic = "abort"`.
  - Buat `crates/portable-executable/Cargo.toml` mewarisi `lints.workspace = true` dan `smallvec.workspace = true`.

- [ ] **Step 2: Tulis kerangka tipe minimal & unit test gagal di `crates/portable-executable/src/header.rs`**

  Buat `types.rs`, `error.rs`, `reader.rs`, `header.rs`, dan `lib.rs` (hanya struktur/signature minimal dengan `todo!()` pada fungsi parser) lalu tulis unit test berikut di `#[cfg(test)] mod tests` pada `header.rs` (memakai builder PE32+ sintetis deterministik, tanpa `.unwrap()`/`.expect()`):
  - `parse_valid_pe32_plus_extracts_headers_and_sections`: membangun image PE32+ valid (`MZ`, `e_lfanew = 0x80`, `PE\0\0`, machine `0x8664`, magic `0x020B`, 2 section `.text` + `.rdata`, `image_base = VirtualAddress::new(0x1_4000_0000)`, `entry_point_rva = RelativeVirtualAddress::new(0x1000)`, `size_of_image = 0x3000`, `section_alignment = 0x1000`, `subsystem = 3`) dan memastikan semua getter + `rva_to_file_offset(RelativeVirtualAddress::new(0x1020)) == Ok(FileOffset::new(0x220))` + `validate_image_layout() == Ok(())`.
  - `parse_pe32_plus_with_twenty_sections_spills_smallvec`: membangun PE32+ dengan 20 section (> kapasitas inline 16) untuk membuktikan jalur *spill* `SmallVec<[SectionHeader; 16]>` ke heap aman di bawah Miri.
  - `parse_pe32_plus_invalid_signatures_and_truncated_input_returns_errors`: menguji slice kosong (`TruncatedHeader`), bukan `MZ` (`InvalidDosSignature`), bukan `PE\0\0` (`InvalidPeSignature`), machine i386 `0x014C` (`UnsupportedMachine(0x014C)`), dan magic PE32 `0x010B` (`UnsupportedOptionalMagic(0x010B)`).
  - `validate_image_layout_unaligned_and_overflow_section_returns_errors`: menguji `section_alignment` bukan pangkat 2 (`InvalidAlignment`) serta `virtual_address + virtual_size` melampaui `size_of_image` atau overflow `u32` (`OutOfBounds` / `IntegerOverflow`).
  - `rva_to_file_offset_out_of_section_returns_out_of_bounds`: memastikan RVA di luar header dan di luar raw data section mengembalikan `Err(PortableExecutableError::OutOfBounds)`.

- [ ] **Step 3: Jalankan test untuk memverifikasi kegagalan awal (RED)**

  Run: `cargo test -p portable-executable`
  Expected: FAIL karena `parse` / `rva_to_file_offset` / `validate_image_layout` belum diimplementasikan.

- [ ] **Step 4: Implementasikan `types.rs`, `reader.rs`, `error.rs`, dan `header.rs` sesuai spesifikasi**

  - `reader.rs`: fungsi helper aman `read_u16_le`, `read_u32_le`, `read_u64_le`, `read_slice`, `checked_add_u32`, `checked_add_usize`, `u32_to_usize` (via `usize::try_from`, nol cast `as` berisiko) tanpa `unsafe`.
    > **Catatan `dead_code = "deny"`:** Di Task 1, definisikan hanya varian `PortableExecutableError` yang sudah dibangun & diuji di Task 1 (`InvalidDosSignature`, `InvalidPeSignature`, `UnsupportedMachine`, `UnsupportedOptionalMagic`, `TruncatedHeader`, `OutOfBounds`, `IntegerOverflow`, `InvalidAlignment`); tambahkan `InvalidRelocationBlock`, `UnsupportedRelocationType`, `InvalidImportDirectory`, `InvalidUtf8String` di Task 2 saat modul `relocation.rs` dan `import.rs` ditambahkan.
  - `header.rs`: parse DOS header (`e_magic == 0x5A4D`, `e_lfanew`), signature `PE\0\0`, COFF header (`Machine == 0x8664`, `NumberOfSections`, `SizeOfOptionalHeader`), Optional Header PE32+ (`Magic == 0x020B`, `AddressOfEntryPoint` -> `RelativeVirtualAddress`, `ImageBase` -> `VirtualAddress`, `SectionAlignment` -> `NonZeroU32::new(...).ok_or(InvalidAlignment)?`, `SizeOfImage`, `SizeOfHeaders`, `Subsystem`, `NumberOfRvaAndSizes` dibatasi maksimum 16 entri), dan loop `NumberOfSections` ke `SmallVec<[SectionHeader; 16]>`. Semua fungsi publik & non-trivial diberi komentar Linux kernel-doc.
  - `rva_to_file_offset`: cek bila `rva.as_u32() < size_of_headers` kembalikan `FileOffset::new(usize::try_from(rva.as_u32())?)` (dengan validasi `< bytes.len()`); selain itu cari section di mana `rva >= virtual_address` dan offset dalam section `< size_of_raw_data`, lalu `checked_add` dengan `pointer_to_raw_data` dan cek `< bytes.len()`.
  - `validate_image_layout`: cek `section_alignment.get().is_power_of_two() && section_alignment.get() >= 0x1000`, `size_of_headers > 0 && size_of_headers <= size_of_image`, `entry_point_rva.as_u32() < size_of_image`, dan tiap section tidak overflow serta `virtual_address + max(virtual_size, size_of_raw_data) <= size_of_image` dan `pointer_to_raw_data + size_of_raw_data <= bytes.len()`.

- [ ] **Step 5: Jalankan unit test, Miri, dan Clippy untuk memverifikasi hijau (GREEN)**

  Run:
  ```bash
  cargo test -p portable-executable && \
  cargo +nightly miri test -p portable-executable && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: semua test PASS, Miri PASS dengan 0 UB & 0 leak, Clippy PASS dengan 0 warning.

- [ ] **Step 6: Commit**

  ```bash
  git add .gitignore AGENTS.md Cargo.toml clippy.toml docs/ crates/portable-executable/
  git commit -m "feat(portable-executable): initialize workspace, AGENTS.md, and PE32+ header parser"
  ```

---

### Task 2: `portable-executable` — Base Relocations (`DIR64`) & Import Directory Parser

**Files:**
- Modify: `crates/portable-executable/src/error.rs`
- Modify: `crates/portable-executable/src/lib.rs`
- Create: `crates/portable-executable/src/relocation.rs`
- Create: `crates/portable-executable/src/import.rs`

**Interfaces:**
- Consumes: `PortableExecutable`, `DataDirectory`, `PortableExecutableError`, `reader::*` dari Task 1.
- Produces:
  - Varian tambahan `PortableExecutableError`: `InvalidRelocationBlock`, `UnsupportedRelocationType(u16)`, `InvalidImportDirectory`, `InvalidUtf8String`
  - `portable_executable::apply_relocations(image: &mut [u8], relocation_directory: DataDirectory, delta: i64) -> Result<usize, PortableExecutableError>`
  - `portable_executable::SymbolLookup<'a>` (`Name(&'a str)` | `Ordinal(u16)`)
  - `portable_executable::ImportedLibrary<'a> { pub original_name: &'a str, pub canonical_name: SmallVec<[u8; 32]> }` dengan `pub fn canonical_str(&self) -> &str`
  - `portable_executable::ImportedSymbol<'a> { pub library_index: usize, pub lookup: SymbolLookup<'a>, pub iat_slot_rva: RelativeVirtualAddress }`
  - `portable_executable::ImportTable<'a> { pub libraries: SmallVec<[ImportedLibrary<'a>; 8]>, pub symbols: SmallVec<[ImportedSymbol<'a>; 64]> }`
  - `PortableExecutable::parse_imports(&self) -> Result<ImportTable<'a>, PortableExecutableError>`

- [ ] **Step 1: Tulis unit test gagal untuk `relocation.rs` dan `import.rs`**

  Tambahkan unit test (tanpa `.unwrap()`/`.expect()`, dengan builder biner deterministik):
  - Di `relocation.rs`:
    - `apply_relocations_dir64_and_absolute_updates_slots_with_signed_delta`: menguji delta positif dan delta negatif pada blok `.reloc` dengan campuran `IMAGE_REL_BASED_DIR64` (`10`) dan padding `IMAGE_REL_BASED_ABSOLUTE` (`0`), memverifikasi nilai `u64` akhir dan jumlah slot yang direlokasi.
    - `apply_relocations_empty_directory_returns_zero`: `relocation_directory.size == 0` -> `Ok(0)`.
    - `apply_relocations_truncated_block_and_out_of_bounds_slot_returns_error` *(Review Focus #2)*: menguji `block_size < 8`, `block_size` melewati akhir direktori (`InvalidRelocationBlock`), tipe relokasi tak didukung `3` (`UnsupportedRelocationType(3)`), serta slot `page_rva + offset + 8 > image.len()` (`OutOfBounds`) dan `virtual_address + size` overflow `u32` (`IntegerOverflow`).
  - Di `import.rs`:
    - `parse_imports_mixed_case_dll_and_ordinal_and_name_succeeds` *(Review Focus #3)*: membangun PE32+ sintetis dengan 2 DLL (`KERNEL32.DLL` mengimpor `WriteFile` via nama dan `#42` via bit-63 ordinal flag `0x8000_0000_0000_002A`, serta `Api-Ms-Win-Core-ProcessThreads-L1-1-0.dll` mengimpor `ExitProcess` via `OriginalFirstThunk == 0` fallback ke `FirstThunk`), memverifikasi `canonical_str()` lowercase, `SymbolLookup::Name`/`Ordinal(42)`, dan `iat_slot_rva` persis.
    - `parse_imports_many_libraries_and_symbols_spills_smallvec`: membangun PE32+ dengan 10 DLL (> inline 8) dan 70 simbol (> inline 64) untuk menguji jalur *spill* `SmallVec` di bawah Miri.
    - `parse_imports_missing_directory_returns_empty_table`: `IMPORT_DIRECTORY_INDEX` berukuran 0 -> `libraries.is_empty() && symbols.is_empty()`.
    - `parse_imports_unterminated_string_or_oob_rva_returns_error` *(Review Focus #2)*: nama DLL/simbol tanpa null terminator atau RVA thunk di luar section -> `Err(PortableExecutableError::InvalidImportDirectory | PortableExecutableError::OutOfBounds)`.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan awal (RED)**

  Run: `cargo test -p portable-executable`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `relocation.rs` dan `import.rs`**

  - `relocation.rs`:
    - Iterasi blok 8-byte header (`page_rva: u32`, `block_size: u32`) di dalam rentang `reloc_start..reloc_end` (validasi `checked_add_u32` & `< image.len()`).
    - Tolak `block_size < 8`, `block_size % 2 != 0`, atau `cursor + block_size > reloc_end` dengan `InvalidRelocationBlock`.
    - Untuk setiap entri `u16`: `entry_type = entry >> 12`, `offset = u32::from(entry & 0x0FFF)`.
      - `0` (`IMAGE_REL_BASED_ABSOLUTE`): lewati.
      - `10` (`IMAGE_REL_BASED_DIR64`): hitung `slot_offset = checked_add_u32(page_rva, offset)` lalu konversi via `usize::try_from`, pastikan `slot_end = checked_add_usize(slot_offset, 8)? <= image.len()`, baca `u64::from_le_bytes`, hitung `old.wrapping_add_signed(delta)`, tulis `to_le_bytes`, tambah counter.
      - Lainnya: `Err(UnsupportedRelocationType(entry_type))`.
  - `import.rs`:
    - Baca `data_directory(IMPORT_DIRECTORY_INDEX)`; bila `size == 0` atau `virtual_address.as_u32() == 0` kembalikan `ImportTable` kosong.
    - Iterasi `IMAGE_IMPORT_DESCRIPTOR` (20 byte tiap entri) hingga 5 field `u32` semuanya 0 (atau mencapai batas `dir_size`, dengan batas pelindung terhadap descriptor tak berujung).
    - Baca C-string null-terminated pada `RelativeVirtualAddress::new(name_rva)` via `rva_to_file_offset`, validasi UTF-8, bangun `canonical_name: SmallVec<[u8; 32]>` memakai `to_ascii_lowercase()`.
    - Pilih `lookup_rva = if original_first_thunk != 0 { original_first_thunk } else { first_thunk }`; iterasi entri `u64` (8 byte) paralel dengan `iat_slot_rva = RelativeVirtualAddress::new(checked_add_u32(first_thunk, byte_offset)?)` hingga `thunk == 0`:
      - Jika `(thunk & (1u64 << 63)) != 0`: `SymbolLookup::Ordinal(u16::try_from(thunk & 0xFFFF)?)`.
      - Jika tidak: `hint_name_rva = RelativeVirtualAddress::new(u32::try_from(thunk)?)`, baca nama C-string di `hint_name_rva.checked_add_u32(2)?` (melewati 2-byte `Hint`).

- [ ] **Step 4: Jalankan unit test, Miri, dan Clippy (GREEN)**

  Run:
  ```bash
  cargo test -p portable-executable && \
  cargo +nightly miri test -p portable-executable && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: semua PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/portable-executable/
  git commit -m "feat(portable-executable): add DIR64 base relocations and import directory parser"
  ```

---

### Task 3: `windows-runtime` — Tipe NT, Konversi Unicode, Trait `NtSyncBackend`, dan `HandleTable`

**Files:**
- Modify: `Cargo.toml` (tambahkan `"crates/windows-runtime"` ke `workspace.members`)
- Create: `crates/windows-runtime/Cargo.toml`
- Create: `crates/windows-runtime/src/lib.rs`
- Create: `crates/windows-runtime/src/nt_types.rs`
- Create: `crates/windows-runtime/src/unicode.rs`
- Create: `crates/windows-runtime/src/ntsync.rs`
- Create: `crates/windows-runtime/src/handle_table.rs`

**Interfaces:**
- Consumes: `smallvec`
- Produces:
  - `windows_runtime::nt_types` (semua newtype `#[repr(transparent)]` dengan compile-time `const _: () = assert!(size_of::<T>() == ...)`):
    - `#[repr(transparent)] pub struct NtStatus(pub u32)` (`STATUS_SUCCESS`, `STATUS_TIMEOUT`, `STATUS_INVALID_HANDLE`, `STATUS_NO_MEMORY`; `size_of == 4`)
    - `#[repr(transparent)] pub struct Handle(pub u64)` (`INVALID_HANDLE_VALUE`, `STD_INPUT_HANDLE`, `STD_OUTPUT_HANDLE`, `STD_ERROR_HANDLE`, `CURRENT_PROCESS`, `PROCESS_HEAP_HANDLE`; `size_of == 8`)
    - `#[repr(transparent)] pub struct Win32Error(pub u32)` (`ERROR_SUCCESS`, `ERROR_INVALID_HANDLE`, `ERROR_NOT_ENOUGH_MEMORY`, `ERROR_INVALID_PARAMETER`, `ERROR_INSUFFICIENT_BUFFER`; `size_of == 4`)
    - `WAIT_OBJECT_0: u32 = 0x0000_0000`, `WAIT_TIMEOUT: u32 = 0x0000_0102`, `WAIT_FAILED: u32 = 0xFFFF_FFFF`, `INFINITE: u32 = 0xFFFF_FFFF`
  - `windows_runtime::unicode`:
    - `pub fn utf16le_to_utf8(units: &[u16]) -> SmallVec<[u8; 256]>`
    - `pub fn utf8_to_utf16le(text: &str) -> SmallVec<[u16; 128]>`
  - `windows_runtime::ntsync`:
    - `#[repr(transparent)] pub struct NtSyncObjectId(pub u32)` (`const` assert `size_of == 4`)
    - `pub enum EventResetMode { Automatic, Manual }` (plus `from_win32_flag(value: i32) -> Self`)
    - `pub enum InitialEventState { Nonsignaled, Signaled }` (plus `from_win32_flag(value: i32) -> Self`)
    - `pub enum EventSignalState { Nonsignaled, Signaled }`
    - `NtSyncError` (`Unavailable`, `InvalidObject`, `IoFailure(i32)`), `NtSyncWaitOutcome` (`Signaled`, `TimedOut`)
    - `pub trait NtSyncBackend`:
      - `fn create_event(&mut self, reset_mode: EventResetMode, initial_state: InitialEventState) -> Result<NtSyncObjectId, NtSyncError>`
      - `fn set_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError>`
      - `fn reset_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError>`
      - `fn wait_single(&mut self, id: NtSyncObjectId, timeout_ms: u32) -> Result<NtSyncWaitOutcome, NtSyncError>`
      - `fn close_object(&mut self, id: NtSyncObjectId) -> Result<(), NtSyncError>`
  - `windows_runtime::handle_table`:
    - `ConsoleStreamKind` (`StandardInput`, `StandardOutput`, `StandardError`)
    - `HandleEntry` (`ConsoleStream(ConsoleStreamKind)`, `NtSyncEvent(NtSyncObjectId)`)
    - `HandleTable` (`new`, `insert`, `get`, `remove`, `is_pseudo_console_handle`)

- [ ] **Step 1: Tambahkan `crates/windows-runtime` ke workspace & tulis unit test gagal untuk `unicode`, `ntsync`, dan `handle_table`**

  Buat `crates/windows-runtime/Cargo.toml` (bergantung pada `smallvec` dan `portable-executable = { path = "../portable-executable" }`, `lints.workspace = true`).
  Tulis unit test berikut (tanpa `.unwrap()`/`.expect()`):
  - Di `unicode.rs`:
    - `utf16le_to_utf8_ascii_and_surrogate_pair_round_trips`: uji ASCII, karakter multibyte BMP (`€`), dan surrogate pair emoji (`🚀` = `[0xD83D, 0xDE80]`).
    - `utf16le_to_utf8_unpaired_surrogates_emit_replacement_character` *(Review Focus #1)*: uji high surrogate berdiri sendiri (`[0xD800]`), low surrogate berdiri sendiri (`[0xDC00]`), dan high surrogate diikuti ASCII (`[0xD800, 0x0041]`) -> menghasilkan `"\u{FFFD}"`, `"\u{FFFD}"`, `"\u{FFFD}A"` tanpa panic.
    - `utf16le_and_utf8_long_strings_spill_smallvec_cleanly` *(Review Focus #1)*: uji input 300 karakter (> kapasitas inline `128` u16 dan `256` u8) dan input kosong `&[]` / `""`.
  - Di `ntsync.rs` (menggunakan `#[cfg(test)] struct MockNtSyncBackend`):
    - `mock_ntsync_manual_reset_event_stays_signaled_until_reset`: create `(EventResetMode::Manual, InitialEventState::Nonsignaled)` -> `wait_single(0) == TimedOut` -> `set_event == Ok(EventSignalState::Nonsignaled)` -> dua kali `wait_single(0) == Signaled` -> `reset_event == Ok(EventSignalState::Signaled)` -> `wait_single(0) == TimedOut` *(Review Focus #4)*.
    - `mock_ntsync_auto_reset_event_consumes_signal_on_wait`: create `(EventResetMode::Automatic, InitialEventState::Signaled)` -> wait pertama `Signaled`, wait kedua `TimedOut`.
    - `mock_ntsync_closed_or_unknown_object_returns_invalid_object`: `close_object` sekali `Ok(())`, operasi ulang dan `close_object` kedua -> `Err(NtSyncError::InvalidObject)`.
  - Di `handle_table.rs`:
    - `handle_table_insert_lookup_remove_lifecycle_succeeds`: alokasi handle berurutan kelipatan 4 (`0x0004`, `0x0008`, ...), lookup valid, lalu `remove` mengembalikan entri asli.
    - `handle_table_double_remove_and_stale_handle_return_none` *(Review Focus #4)*: setelah `remove(h1)` dan `insert` baru, `get(h1)` dan `remove(h1)` tetap `None` (anti-aliasing: slot boleh dipakai ulang hanya dengan nilai handle/generasi baru, atau generator handle non-tabrakan).
    - `handle_table_pseudo_console_handles_recognized_and_not_in_table` *(Review Focus #4)*: `is_pseudo_console_handle` mengenali `STD_INPUT_HANDLE`/`STD_OUTPUT_HANDLE`/`STD_ERROR_HANDLE`, dan `remove(STD_OUTPUT_HANDLE)` mengembalikan `None`.
    - `handle_table_exceeding_inline_capacity_spills_smallvec`: masukkan 40 handle (> kapasitas inline 32) dan verifikasi semuanya dapat diakses dan dihapus rapi di bawah Miri.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan awal (RED)**

  Run: `cargo test -p windows-runtime`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `nt_types.rs`, `unicode.rs`, `ntsync.rs`, dan `handle_table.rs`**

  - `unicode.rs`: pakai `core::char::decode_utf16(units.iter().copied())`, petakan `Err(_)` ke `core::char::REPLACEMENT_CHARACTER` (`\u{FFFD}`), encode ke buffer 4-byte stack lalu `extend_from_slice` ke `SmallVec<[u8; 256]>`. Untuk `utf8_to_utf16le`, iterasi `text.encode_utf16()` ke `SmallVec<[u16; 128]>`.
  - `handle_table.rs`: simpan `SmallVec<[Option<Slot>; 32]>` dengan `struct Slot { generation: u16, entry: HandleEntry }` dan enkode handle 32-bit ramah Win64 lewat `u64::from(generation)` dan `u64::try_from(index)` (`checked_add(1)` lalu shift `<< 2`, selalu kelipatan 4, bukan 0, bebas tabrakan setelah close + reuse, tanpa cast `as` yang memotong bit).
  - Semua tipe dan konstanta yang didefinisikan harus dipakai atau dipublikasikan dengan benar tanpa satu pun peringatan `dead_code`.

- [ ] **Step 4: Jalankan unit test, Miri, dan Clippy (GREEN)**

  Run:
  ```bash
  cargo test -p windows-runtime && \
  cargo +nightly miri test -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: semua PASS, 0 UB, 0 leak, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add Cargo.toml crates/windows-runtime/
  git commit -m "feat(windows-runtime): add NT types, UTF-16LE/UTF-8 SmallVec codec, NtSyncBackend trait, and HandleTable"
  ```

---

### Task 4: `windows-runtime` — `SymbolRegistry`, Forwarding `api-ms-win-core-*`, dan Formatter Diagnostik

**Files:**
- Modify: `crates/windows-runtime/src/lib.rs`
- Create: `crates/windows-runtime/src/symbol_registry.rs`
- Create: `crates/windows-runtime/src/diagnostics.rs`

**Interfaces:**
- Consumes: `portable_executable::{PortableExecutable, ImportTable, SymbolLookup, RelativeVirtualAddress, VirtualAddress}` dari Tasks 1–2.
- Produces:
  - `windows_runtime::symbol_registry`:
    - `pub enum SymbolId` dengan tepat 24 varian:
      `GetStdHandle`, `WriteFile`, `WriteConsoleW`, `GetFileType`, `ExitProcess`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetLastError`, `SetLastError`, `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapFree`, `VirtualAlloc`, `VirtualFree`, `TlsAlloc`, `TlsGetValue`, `TlsSetValue`, `TlsFree`, `CreateEventW`, `SetEvent`, `ResetEvent`, `WaitForSingleObject`, `CloseHandle`
    - `pub struct SymbolEntry { pub id: SymbolId, pub library: &'static str, pub name: &'static str }`
    - `pub enum SymbolStatus { Ready(SymbolId), Missing }`
    - `pub struct AuditedSymbol<'a> { pub library_name: &'a str, pub canonical_library: SmallVec<[u8; 32]>, pub lookup: SymbolLookup<'a>, pub iat_slot_rva: RelativeVirtualAddress, pub status: SymbolStatus }`
    - `pub struct ImportAuditReport<'a> { pub entries: SmallVec<[AuditedSymbol<'a>; 64]>, pub ready_count: usize, pub missing_count: usize }`
    - `pub struct SymbolRegistry` (`milestone_zero`, `canonicalize_library_name`, `resolve`, `audit_imports`)
  - `windows_runtime::diagnostics`:
    - `pub fn format_inspect_report<W: core::fmt::Write>(writer: &mut W, executable: &PortableExecutable<'_>, report: &ImportAuditReport<'_>) -> core::fmt::Result`
    - `pub fn format_missing_symbol<W: core::fmt::Write>(writer: &mut W, library: &str, lookup: SymbolLookup<'_>, caller_rip: VirtualAddress) -> core::fmt::Result`
    - `pub fn format_symbol_call<W: core::fmt::Write>(writer: &mut W, library: &str, name: &str, result_hex: u64) -> core::fmt::Result`

- [ ] **Step 1: Tulis unit test gagal untuk `symbol_registry.rs` dan `diagnostics.rs`**

  - Di `symbol_registry.rs`:
    - `symbol_registry_resolves_all_twenty_four_milestone_zero_symbols`: memverifikasi seluruh 24 simbol `kernel32.dll` teresolusi ke `SymbolId` yang tepat dan `SymbolRegistry::milestone_zero()` punya tepat 24 entri.
    - `symbol_registry_forwards_api_ms_win_core_dlls_to_kernel32` *(Review Focus #3)*: memverifikasi `api-ms-win-core-processthreads-l1-1-0.dll` + `ExitProcess` dan `api-ms-win-core-synch-l1-2-0.dll` + `CreateEventW` mengarah ke `SymbolId::ExitProcess` / `SymbolId::CreateEventW`, sementara `user32.dll` tidak di-forward.
    - `symbol_registry_audit_imports_classifies_ready_missing_and_ordinals` *(Review Focus #3)*: membuat `ImportTable` berisi 2 simbol siap (`kernel32.dll!WriteFile`, `api-ms-win-core-heap-l1-1-0.dll!HeapAlloc`), 1 simbol hilang (`kernel32.dll!GetVolumeInformationW`), dan 1 import by ordinal (`kernel32.dll!#99`) -> `ready_count == 2`, `missing_count == 2`.
  - Di `diagnostics.rs`:
    - `diagnostics_format_missing_symbol_matches_spec_for_name_and_ordinal` *(Review Focus #3)*: memeriksa output persis:
      - `[MISSING] kernel32.dll!GetVolumeInformationW (called from 0x140001040)\n`
      - `[MISSING] kernel32.dll!#42 (called from 0x140001080)\n`
    - `diagnostics_format_symbol_call_emits_call_line`: memeriksa `[CALL] kernel32.dll!WriteFile -> 0x1\n`.
    - `diagnostics_format_inspect_report_lists_headers_status_and_summary`: memeriksa output `inspect` menampilkan entry RVA, image base, jumlah section, baris `READY` / `MISSING`, dan ringkasan `2 ready, 1 missing`, serta tidak mengandung kata `dolphin` atau `shadow`.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan awal (RED)**

  Run: `cargo test -p windows-runtime`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `symbol_registry.rs` dan `diagnostics.rs`**

  - `symbol_registry.rs`: tabel statis `const MILESTONE_ZERO_SYMBOLS: [SymbolEntry; 24]`. `canonicalize_library_name(lowercase_dll)` mengembalikan `"kernel32.dll"` jika `lowercase_dll.starts_with("api-ms-win-core-")`, selain itu `lowercase_dll`. `audit_imports` menelusuri `imports.symbols`, mengklasifikasikan `SymbolLookup::Name` lewat `resolve`, dan selalu menandai `SymbolLookup::Ordinal(_)` sebagai `SymbolStatus::Missing` di M0.
  - `diagnostics.rs`: seluruh formatter generik atas `core::fmt::Write` (bebas `std`, bisa langsung dipakai dengan sink stack-buffer di `linux-host` dan `String` di unit test). Pastikan pesan bersih, informatif, dan tanpa kata `dolphin`/`shadow`.

- [ ] **Step 4: Jalankan unit test, Miri, dan Clippy untuk kedua crate inti (GREEN)**

  Run:
  ```bash
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: semua PASS, Miri PASS 0 UB & 0 leak, Clippy PASS 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/windows-runtime/
  git commit -m "feat(windows-runtime): add 24-symbol registry, api-ms-win-core forwarding, and diagnostic formatters"
  ```

---

### Task 5: `linux-host` — Raw Syscall Linux x86-64, `MmapAllocator`, dan Driver `/dev/ntsync`

**Files:**
- Modify: `Cargo.toml` (tambahkan `"crates/linux-host"` ke `workspace.members`)
- Create: `crates/linux-host/Cargo.toml`
- Create: `crates/linux-host/src/lib.rs`
- Create: `crates/linux-host/src/syscall.rs`
- Create: `crates/linux-host/src/allocator.rs`
- Create: `crates/linux-host/src/ntsync_device.rs`

**Interfaces:**
- Consumes: `windows_runtime::ntsync::{EventResetMode, EventSignalState, InitialEventState, NtSyncBackend, NtSyncError, NtSyncObjectId, NtSyncWaitOutcome}`, `portable_executable::{PortableExecutableError, VirtualAddress}`.
- Produces:
  - `linux_host::HostError` (`NtSyncUnavailable(Errno)`, `SyscallFailed(Errno)`, `PortableExecutable(PortableExecutableError)`, `IoError(&'static str)`, `TrapTableOverflow`)
  - `linux_host::syscall`:
    - `#[repr(transparent)] pub struct FileDescriptor(i32)` (`from_raw`, `as_raw`, konstanta `STANDARD_INPUT = FileDescriptor(0)`, `STANDARD_OUTPUT = FileDescriptor(1)`, `STANDARD_ERROR = FileDescriptor(2)`, `AT_FDCWD = FileDescriptor(-100)`) + `const` assert `size_of == 4`
    - `#[repr(transparent)] pub struct Errno(pub i32)` (konstanta: `ENOENT = 2`, `EACCES = 13`, `EINVAL = 22`, `ETIMEDOUT = 110`) + `const` assert `size_of == 4`
    - `PROT_NONE`, `PROT_READ`, `PROT_WRITE`, `PROT_EXEC`, `MAP_PRIVATE`, `MAP_ANONYMOUS`, `MAP_FIXED_NOREPLACE`, `O_RDONLY`, `O_RDWR`, `O_CLOEXEC`, `O_NONBLOCK`, `ARCH_SET_GS = 0x1001`
    - `sys_read(fd: FileDescriptor, buf: &mut [u8]) -> Result<usize, Errno>`
    - `sys_write(fd: FileDescriptor, buf: &[u8]) -> Result<usize, Errno>`
    - `sys_openat(dirfd: FileDescriptor, path_nul: &[u8], flags: i32, mode: u32) -> Result<FileDescriptor, Errno>`
    - `sys_close(fd: FileDescriptor) -> Result<(), Errno>`
    - `sys_fstat_size(fd: FileDescriptor) -> Result<u64, Errno>`
    - `sys_mmap(hint: Option<VirtualAddress>, len: core::num::NonZeroUsize, prot: i32, flags: i32, fd: Option<FileDescriptor>, offset: i64) -> Result<core::ptr::NonNull<u8>, Errno>`
    - `sys_mprotect(addr: core::ptr::NonNull<u8>, len: core::num::NonZeroUsize, prot: i32) -> Result<(), Errno>`
    - `sys_munmap(addr: core::ptr::NonNull<u8>, len: core::num::NonZeroUsize) -> Result<(), Errno>`
    - `sys_ioctl(fd: FileDescriptor, request: u64, arg: *mut u8) -> Result<u64, Errno>`
    - `sys_arch_prctl(code: i32, addr: u64) -> Result<(), Errno>`
    - `sys_clock_gettime_monotonic_ns() -> Result<u64, Errno>`
    - `sys_getpid() -> u32`, `sys_gettid() -> u32`, `sys_exit_group(code: i32) -> !`
  - `linux_host::allocator::MmapAllocator` (`pub const fn new() -> Self`, `impl core::alloc::GlobalAlloc`, *strict provenance* memakai `NonNull<u8>`)
  - `linux_host::ntsync_device::LinuxNtSyncDevice` (`pub fn open() -> Result<Self, HostError>`, `pub fn open_path(path_nul: &[u8]) -> Result<Self, HostError>`, `impl NtSyncBackend`, `impl Drop`)

- [ ] **Step 1: Tambahkan `crates/linux-host` ke workspace & tulis unit test gagal untuk `syscall`, `allocator`, dan `ntsync_device`**

  Buat `crates/linux-host/Cargo.toml` (`smallvec`, `portable-executable`, `windows-runtime`, `lints.workspace = true`).
  Tulis unit test berikut (tanpa `.unwrap()`/`.expect()`):
  - Di `syscall.rs`:
    - `syscall_clock_pid_tid_and_mmap_round_trip_succeed`: verifikasi `sys_clock_gettime_monotonic_ns()` non-nol dan monoton, `sys_getpid() > 0`, `sys_gettid() > 0`, serta `sys_mmap` 4096 byte -> tulis/baca -> `sys_mprotect(PROT_READ)` -> `sys_munmap`.
    - `syscall_openat_nonexistent_path_returns_enoent`: `sys_openat(FileDescriptor::AT_FDCWD, b"/nonexistent_win64_test_path\0", O_RDONLY, 0) == Err(Errno(2))`.
  - Di `allocator.rs`:
    - `mmap_allocator_alloc_write_realloc_and_dealloc_preserves_data`: uji `GlobalAlloc::alloc` ukuran 64 byte (align 8), isi pola byte, `realloc` naik ke 8192 byte (verifikasi 64 byte awal utuh), `realloc` turun ke 32 byte, lalu `dealloc`.
    - `mmap_allocator_high_alignment_returns_aligned_pointer`: uji `Layout::from_size_align(128, 64)` dan `Layout::from_size_align(256, 4096)` memastikan `ptr.addr() % align == 0`.
  - Di `ntsync_device.rs`:
    - `linux_ntsync_open_missing_device_fails_loudly_without_fallback`: `LinuxNtSyncDevice::open_path(b"/dev/nonexistent_ntsync_device\0")` mengembalikan `Err(HostError::NtSyncUnavailable(_))`.
    - `linux_ntsync_event_create_set_reset_and_wait_against_real_kernel` *(Review Focus #4)*: membuka `/dev/ntsync` asli di kernel Linux, membuat `(EventResetMode::Manual, InitialEventState::Nonsignaled)` -> `wait_single(id, 0) == Ok(TimedOut)` -> `wait_single(id, 5) == Ok(TimedOut)` -> `set_event(id) == Ok(EventSignalState::Nonsignaled)` -> `wait_single(id, 0) == Ok(Signaled)` -> `wait_single(id, u32::MAX) == Ok(Signaled)` -> `reset_event(id) == Ok(EventSignalState::Signaled)` -> `wait_single(id, 0) == Ok(TimedOut)` -> `close_object(id) == Ok(())`.
    - `linux_ntsync_auto_reset_event_resets_after_single_wait`: membuat `(EventResetMode::Automatic, InitialEventState::Signaled)` -> wait pertama `Signaled`, wait kedua `TimedOut`, lalu `close_object`.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan awal (RED)**

  Run: `cargo test -p linux-host`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `syscall.rs`, `allocator.rs`, dan `ntsync_device.rs`**

  - `syscall.rs`: implementasikan helper `unsafe fn syscall1..syscall6` memakai `core::arch::asm!("syscall", inlateout("rax") nr => ret, ..., out("rcx") _, out("r11") _, options(nostack))`. Konversi return value `(-4095isize..=-1)` ke `Err(Errno(i32::try_from(-ret)...))`. Nomor syscall Linux x86-64 yang dipakai: `SYS_READ = 0`, `SYS_WRITE = 1`, `SYS_CLOSE = 3`, `SYS_FSTAT = 5`, `SYS_MMAP = 9`, `SYS_MPROTECT = 10`, `SYS_MUNMAP = 11`, `SYS_IOCTL = 16`, `SYS_GETPID = 39`, `SYS_ARCH_PRCTL = 158`, `SYS_GETTID = 186`, `SYS_CLOCK_GETTIME = 228`, `SYS_EXIT_GROUP = 231`, `SYS_OPENAT = 257`. Pada `sys_fstat_size`, gunakan `#[repr(C)] struct LinuxStat` x86-64 bertipe fixed-width (`u64`/`i64`/`u32`) dengan compile-time `const _: () = assert!(core::mem::size_of::<LinuxStat>() == 144)` dan `const _: () = assert!(core::mem::offset_of!(LinuxStat, st_size) == 48)`.
  - `allocator.rs` (*strict provenance* penuh, nol `usize -> *mut u8` round-trip):
    - `#[repr(C)] struct AllocationHeader { map_base: NonNull<u8>, map_len: NonZeroUsize }` (`const` assert `size_of == 16`).
    - Untuk setiap `alloc(layout)`: tangani `layout.size() == 0` dengan `layout.dangling()` (atau `NonNull::dangling()`); hitung `header_size = core::mem::size_of::<AllocationHeader>()`, `align = layout.align().max(16)`, `total = align_up_checked(header_size.checked_add(align)?.checked_add(layout.size())?, 4096)?` (`NonZeroUsize`).
    - Panggil `sys_mmap(None, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, None, 0)` -> `map_base: NonNull<u8>`.
    - Hitung offset tanpa integer-to-pointer cast: `after_header = map_base.byte_add(header_size)`, `pad = after_header.as_ptr().align_offset(align)`, `user_ptr = after_header.byte_add(pad)`, lalu tulis `AllocationHeader { map_base, map_len: total }` ke `user_ptr.byte_sub(header_size).cast::<AllocationHeader>()`.
    - Pada `dealloc(ptr, layout)`: bila `layout.size() == 0` return; baca `AllocationHeader` di `ptr.byte_sub(header_size).cast::<AllocationHeader>()` lalu panggil `sys_munmap(header.map_base, header.map_len)` memakai provenance asli `header.map_base`.
    - Pada `realloc(ptr, layout, new_size)`: alokasi baru, salin `min(layout.size(), new_size)` byte via `core::ptr::copy_nonoverlapping`, lalu `dealloc` lama.
    - Setiap blok `unsafe` memiliki komentar `// SAFETY:` lengkap.
  - `ntsync_device.rs`:
    - Konstanta UAPI fixed-width terverifikasi dari `/usr/include/linux/ntsync.h`:
      - `NTSYNC_IOC_CREATE_EVENT: u64 = 0x4008_4E87` (`#[repr(C)] struct NtSyncEventArgs { manual: u32, signaled: u32 }` + `const _: () = assert!(core::mem::size_of::<NtSyncEventArgs>() == 8)`)
      - `NTSYNC_IOC_EVENT_SET: u64 = 0x8004_4E88` (dipanggil pada **event fd**, arg = `&mut prev_state as *mut u32 as *mut u8`)
      - `NTSYNC_IOC_EVENT_RESET: u64 = 0x8004_4E89` (dipanggil pada **event fd**, arg = `&mut prev_state as *mut u32 as *mut u8`)
      - `NTSYNC_IOC_WAIT_ANY: u64 = 0xC028_4E82` (dipanggil pada **`device_fd`**, `#[repr(C)] struct NtSyncWaitArgs { timeout: u64, objs: u64, count: u32, index: u32, flags: u32, owner: u32, alert: u32, pad: u32 }` + `const _: () = assert!(core::mem::size_of::<NtSyncWaitArgs>() == 40)`)
    - Konversi `EventResetMode` / `InitialEventState` ke `0u32`/`1u32` di `create_event`, dan `prev_state` ke `EventSignalState` di `set_event`/`reset_event`.
    - Hitung `timeout` untuk `wait_single(id, timeout_ms)`:
      - `timeout_ms == u32::MAX` (`INFINITE`) -> `u64::MAX`
      - `timeout_ms == 0` -> `0`
      - selain itu -> `sys_clock_gettime_monotonic_ns()?.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000))`
    - Jika `sys_ioctl` mengembalikan `Err(Errno(110))` (`ETIMEDOUT`), kembalikan `Ok(NtSyncWaitOutcome::TimedOut)`.
    - `close_object(id)` memanggil `sys_close(FileDescriptor::from_raw(i32::try_from(id.0)...))`.

- [ ] **Step 4: Jalankan unit test, Miri (crate inti), dan Clippy (GREEN)**

  Run:
  ```bash
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: semua PASS termasuk tes `/dev/ntsync` nyata di kernel Linux, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add Cargo.toml crates/linux-host/
  git commit -m "feat(linux-host): add raw x86-64 Linux syscalls, MmapAllocator, and /dev/ntsync driver"
  ```

---

### Task 6: `linux-host` — TEB/PEB, Trap Thunk `RX`, 24 Handler `extern "win64"`, dan Image Loader

**Files:**
- Modify: `crates/linux-host/src/lib.rs`
- Create: `crates/linux-host/src/thread_context.rs`
- Create: `crates/linux-host/src/trap_thunk.rs`
- Create: `crates/linux-host/src/win64_api.rs`
- Create: `crates/linux-host/src/image_loader.rs`

**Interfaces:**
- Consumes: `portable_executable::*`, `windows_runtime::*`, `syscall::*`, `allocator::MmapAllocator`, `ntsync_device::LinuxNtSyncDevice`.
**Produces:**
  - `linux_host::image_loader::SymbolTraceMode` (`Disabled`, `Enabled`)
  - `linux_host::thread_context::{ProcessEnvironmentBlock, ThreadEnvironmentBlock, ThreadContext}` (fixed-width `#[repr(C)]` + compile-time `const` size & `offset_of!` assertions)
  - `linux_host::trap_thunk::{MissingSymbolDescriptor, TrapTable}` (`build`, `entry_address(&self, index: usize) -> Option<VirtualAddress>`, `descriptor`)
  - `linux_host::win64_api::handler_address(id: SymbolId) -> VirtualAddress`
  - `linux_host::image_loader::inspect_executable(pe_bytes: &[u8], out_fd: FileDescriptor) -> Result<(), HostError>`
  - `linux_host::image_loader::load_and_run_executable(pe_bytes: &[u8], trace_mode: SymbolTraceMode) -> Result<i32, HostError>`

- [ ] **Step 1: Tulis unit test gagal untuk `thread_context`, `trap_thunk`, dan `win64_api`/`image_loader`**

  - Di `thread_context.rs`:
    - Compile-time assertions `const _: () = assert!(...)` langsung di modul (diverifikasi saat kompilasi!) untuk `size_of::<ThreadEnvironmentBlock>() == 0x1680`, `size_of::<ProcessEnvironmentBlock>()`, serta `offset_of!` tepat pada: `stack_base == 0x08`, `stack_limit == 0x10`, `self_pointer == 0x30`, `process_id == 0x40`, `thread_id == 0x48`, `process_environment_block == 0x60`, `last_error_value == 0x68`, `tls_slots == 0x1480`.
    - `teb_field_offsets_match_windows_x64_abi`: unit test pendamping memverifikasi inisialisasi `ThreadContext` mengisi `self_pointer` dan `process_environment_block` sesuai alamat alokasi `NonNull`.
    - `thread_context_tls_alloc_set_get_free_and_exhaustion`: uji alokasi TLS index `0..64`, set/get nilai, `free` lalu alokasi ulang, serta alokasi ke-65 mengembalikan `None` (`TLS_OUT_OF_INDEXES = 0xFFFF_FFFF`).
  - Di `trap_thunk.rs`:
    - `trap_table_generates_sixteen_byte_stubs_with_valid_rip_relative_target` *(Review Focus #3)*: bangun `TrapTable` dengan 3 simbol hilang, verifikasi setiap stub berukuran 16 byte, byte `[0] == 0xB8` (`mov eax, imm32`), `[1..5]` menyimpan `index` little-endian, `[5..7] == [0xFF, 0x25]` (`jmp qword ptr [rip + rel32]`), `[7..11]` menargetkan persis offset `0` halaman trap (tempat alamat 64-bit `common_trap_stub` disimpan), dan alamat 64-bit di `[0..8]` non-nol.
    - `trap_table_handles_more_than_two_hundred_sixty_symbols_across_multiple_pages` *(Review Focus #3)*: bangun `TrapTable` dengan 260 simbol hilang (> 255 per halaman 4 KiB) dan verifikasi `entry_address(259)` valid tanpa overflow.
  - Di `win64_api.rs`:
    - `win64_api_maps_all_twenty_four_symbol_ids_to_distinct_nonzero_handlers`: verifikasi semua 24 varian `SymbolId` menghasilkan alamat fungsi non-nol yang unik (tidak ada dua `SymbolId` tak sengaja menunjuk handler sama).
    - `win64_api_close_pseudo_handle_and_double_close_event_behave_safely` *(Review Focus #4)*: uji runtime state langsung — `CloseHandle(STD_OUTPUT_HANDLE)` tidak mem-panic dan tidak menghapus stdout, sedangkan `CloseHandle` 2x pada event valid mengembalikan `1` lalu `0` dengan `GetLastError() == ERROR_INVALID_HANDLE`.
  - Di `image_loader.rs`:
    - `image_loader_maps_and_relocates_synthetic_pe_at_non_preferred_base` *(Review Focus #2)*: uji helper internal `map_image_at_base` yang memetakan PE sintetis ke alamat berbeda dari `image_base` bawaan, memverifikasi pointer `DIR64` di section data berubah sebesar `actual_base - preferred_base` sebelum `mprotect` akhir diterapkan.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan awal (RED)**

  Run: `cargo test -p linux-host`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `thread_context.rs`, `trap_thunk.rs`, `win64_api.rs`, dan `image_loader.rs`**

  - `thread_context.rs`:
    - `#[repr(C)] pub struct ThreadEnvironmentBlock` dan `ProcessEnvironmentBlock` bertipe 100% fixed-width (`u32`/`u64`, nol `usize`), dialokasikan via `sys_mmap` (`NonNull<ThreadEnvironmentBlock>` / `NonNull<ProcessEnvironmentBlock>`, di-`munmap` saat `Drop`).
    - `ThreadContext::install_gs(&self)` memanggil `sys_arch_prctl(ARCH_SET_GS, u64::try_from(self.teb.addr().get())...)`.
    - Simpan `tls_allocated_mask: u64` (64 slot sesuai `tls_slots: [u64; 64]` di `gs:[0x1480]`).
  - `trap_thunk.rs`:
    - Memegang `base: NonNull<u8>` dan `mapped_len: NonZeroUsize`; menulis seluruh stub dengan `base.byte_add(slot_offset)` (*strict provenance*).
    - Layout memori trap:
      - Offset `0..8`: alamat 64-bit `common_trap_stub` (`(common_trap_stub as *const ()).addr() as u64` via `TryFrom`).
      - Offset `8..16`: padding nol.
      - Untuk setiap simbol hilang `i` (`0..count`): slot pada `slot_offset = checked_mul(i + 1, 16)`:
        - `B8 <u32::try_from(i) LE>` (5 byte)
        - `FF 25 <rel32 as i32 LE>` (6 byte), dengan `rel32 = -i32::try_from(slot_offset + 11)?` (menunjuk tepat ke `[page_base + 0]`, bekerja di jarak berapapun antara `mmap` dan PIE `.text`!).
        - `0F 0B 90 90 90` (`ud2; nop; nop; nop`, 5 byte).
    - Setelah seluruh stub tertulis, panggil `sys_mprotect(base, mapped_len, PROT_READ | PROT_EXEC)` (W^X ketat, tidak pernah RWX).
    - `#[unsafe(naked)] unsafe extern "C" fn common_trap_stub()`:
      ```rust
      core::arch::naked_asm!(
          "mov edi, eax",
          "mov rsi, [rsp]",
          "and rsp, -16",
          "call {handler}",
          "ud2",
          handler = sym handle_missing_symbol,
      );
      ```
  - `win64_api.rs`:
    - Simpan `static ACTIVE_RUNTIME: AtomicPtr<RuntimeState>` yang diinisialisasi sebelum melompat ke entry point PE64 (dengan guard `Drop` yang me-reset ke null).
    - `RuntimeState` memegang: `ntsync: LinuxNtSyncDevice`, `handles: HandleTable`, `thread_context: ThreadContext`, `trap_table: TrapTable`, `trace_mode: SymbolTraceMode`, `virtual_allocs: SmallVec<[VirtualMapping; 16]>`, `heap_allocs: SmallVec<[HeapBlock; 32]>` (keduanya menyimpan `base: NonNull<u8>` dan ukuran `NonZeroUsize`).
    - Implementasikan tepat 24 fungsi `extern "win64" fn` dengan **100% parameter fixed-width** (`u32`, `u64`, `i32`, pointer raw; nol `usize`/`isize` di signature ABI) lalu konversi segera ke `Handle`, `Win32Error`, `EventResetMode`, `InitialEventState`:
      1. `win64_get_std_handle(std_handle: u32) -> u64` (`-10`/`-11`/`-12` -> pseudo-handle `STD_INPUT_HANDLE`/`STD_OUTPUT_HANDLE`/`STD_ERROR_HANDLE`; lainnya `INVALID_HANDLE_VALUE`).
      2. `win64_write_file(handle: u64, buffer: *const u8, bytes_to_write: u32, bytes_written: *mut u32, _overlapped: *mut u8) -> i32` (tulis ke `FileDescriptor::STANDARD_OUTPUT`/`STANDARD_ERROR` via `sys_write`, isi `*bytes_written` jika non-null).
      3. `win64_write_console_w(handle: u64, buffer: *const u16, chars_to_write: u32, chars_written: *mut u32, _reserved: *mut u8) -> i32` (konversi via `utf16le_to_utf8`, tulis ke `STANDARD_OUTPUT`/`STANDARD_ERROR`, isi `*chars_written`).
      4. `win64_get_file_type(handle: u64) -> u32` (`FILE_TYPE_CHAR = 0x0002` untuk pseudo-handle konsol, `FILE_TYPE_UNKNOWN = 0` + `ERROR_INVALID_HANDLE` selainnya).
      5. `win64_exit_process(exit_code: u32) -> !` (cetak trace bila `SymbolTraceMode::Enabled`, panggil `sys_exit_group(i32::from_ne_bytes(exit_code.to_ne_bytes()))`).
      6. `win64_get_current_process_id() -> u32` (`sys_getpid()`).
      7. `win64_get_current_thread_id() -> u32` (`sys_gettid()`).
      8. `win64_get_last_error() -> u32` (baca `teb.last_error_value`).
      9. `win64_set_last_error(code: u32)` (tulis `teb.last_error_value`).
      10. `win64_get_process_heap() -> u64` (`PROCESS_HEAP_HANDLE.0`).
      11. `win64_heap_alloc(heap: u64, flags: u32, bytes: u64) -> *mut u8` (konversi `bytes` lewat `usize::try_from`, dukung `HEAP_ZERO_MEMORY = 0x08`, validasi `Handle(heap) == PROCESS_HEAP_HANDLE`).
      12. `win64_heap_realloc(heap: u64, flags: u32, mem: *mut u8, bytes: u64) -> *mut u8` (konversi `bytes` lewat `usize::try_from`, salin min(old, new), zero-fill bagian tambahan bila `HEAP_ZERO_MEMORY`).
      13. `win64_heap_free(heap: u64, _flags: u32, mem: *mut u8) -> i32`.
      14. `win64_virtual_alloc(address: *mut u8, size: u64, _alloc_type: u32, protect: u32) -> *mut u8` (`sys_mmap` ber-halaman via `usize::try_from(size)`, konversi proteksi `PAGE_READONLY`/`PAGE_READWRITE`/`PAGE_EXECUTE_READ`, catat `NonNull<u8>` di `virtual_allocs`).
      15. `win64_virtual_free(address: *mut u8, _size: u64, _free_type: u32) -> i32` (cari di `virtual_allocs`, `sys_munmap`).
      16. `win64_tls_alloc() -> u32`.
      17. `win64_tls_get_value(index: u32) -> *mut u8` (menetapkan `last_error = 0` saat index valid sesuai dokumentasi Win32).
      18. `win64_tls_set_value(index: u32, value: *mut u8) -> i32`.
      19. `win64_tls_free(index: u32) -> i32`.
      20. `win64_create_event_w(_attrs: *mut u8, manual_reset: i32, initial_state: i32, _name: *const u16) -> u64` (konversi ke `EventResetMode::from_win32_flag` & `InitialEventState::from_win32_flag` -> `LinuxNtSyncDevice::create_event` -> simpan di `HandleTable`).
      21. `win64_set_event(handle: u64) -> i32` (lewat `LinuxNtSyncDevice::set_event`).
      22. `win64_reset_event(handle: u64) -> i32` (lewat `LinuxNtSyncDevice::reset_event`).
      23. `win64_wait_for_single_object(handle: u64, timeout_ms: u32) -> u32` (lewat `LinuxNtSyncDevice::wait_single` -> `WAIT_OBJECT_0` / `WAIT_TIMEOUT` / `WAIT_FAILED`).
      24. `win64_close_handle(handle: u64) -> i32` (no-op sukses untuk pseudo-handle konsol; untuk handle tabel hapus + `close_object`; untuk invalid/double-close set `ERROR_INVALID_HANDLE` dan kembalikan `0`).
    - Setiap handler memanggil helper `trace_call_if_enabled` saat `trace_mode == SymbolTraceMode::Enabled` yang menulis `[CALL] kernel32.dll!<nama> -> 0x<hasil>\n` ke `FileDescriptor::STANDARD_ERROR` memakai `format_symbol_call` ke buffer stack `SmallVec<[u8; 256]>`.
    - `handle_missing_symbol(missing_index: u32, caller_rip: u64) -> !`: ambil deskriptor dari `ACTIVE_RUNTIME.trap_table`, format via `format_missing_symbol(..., VirtualAddress::new(caller_rip))`, tulis ke `FileDescriptor::STANDARD_ERROR`, lalu `sys_exit_group(127)`.
  - `image_loader.rs`:
    - `inspect_executable`: parse PE32+, validasi layout, parse imports, audit lewat `SymbolRegistry::milestone_zero()`, tulis laporan lewat `format_inspect_report` ke `out_fd: FileDescriptor`.
    - `load_and_run_executable(pe_bytes: &[u8], trace_mode: SymbolTraceMode)`:
      1. Parse & validasi PE32+ dan impor.
      2. Buka `LinuxNtSyncDevice::open()?` (gagal tegas bila `/dev/ntsync` tidak tersedia).
      3. Peta `size_of_image` (dibulatkan ke kelipatan 4096 via `checked_add`, `NonZeroUsize`) via `sys_mmap` (coba `Some(executable.image_base())` tanpa `MAP_FIXED`, jika alamat berbeda pakai alamat hasil kernel `NonNull<u8>`), salin header + setiap section raw data via `base.byte_add(...)`.
      4. Jika `actual_base != executable.image_base()`, hitung delta bertanda (`i64`) dengan aman lalu jalankan `apply_relocations(image_slice, reloc_dir, delta)?`.
      5. Bangun `TrapTable` untuk semua entri `SymbolStatus::Missing`, lalu tambal setiap slot IAT (`iat_slot_rva`) dengan `handler_address(id).to_le_bytes()` (jika `Ready`) atau `trap_table.entry_address(missing_idx).to_le_bytes()` (jika `Missing`).
      6. Terapkan `sys_mprotect` per section sesuai bit `IMAGE_SCN_MEM_READ` / `IMAGE_SCN_MEM_WRITE` / `IMAGE_SCN_MEM_EXECUTE` (header dibuat `PROT_READ`; hindari RWX).
      7. Inisialisasi `ThreadContext` (set `stack_base`/`stack_limit` dari `rsp` saat ini, `install_gs()`), pasang `ACTIVE_RUNTIME`, buat pointer fungsi `extern "win64" fn() -> u32` dari `base.byte_add(entry_point_rva)` (*strict provenance*), panggil, dan kembalikan `i32::from_ne_bytes(exit_code.to_ne_bytes())`.

- [ ] **Step 4: Jalankan unit test, Miri (crate inti), dan Clippy (GREEN)**

  Run:
  ```bash
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: semua PASS, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/
  git commit -m "feat(linux-host): add TEB/PEB, RX trap thunks, 24 win64 API handlers, and PE64 image loader"
  ```

---

### Task 7: `executable-runner` — Binary `#![no_std]` `win64-runner` (`_start`, `inspect`, `run`)

**Files:**
- Modify: `Cargo.toml` (tambahkan `"crates/executable-runner"` ke `workspace.members`)
- Create: `crates/executable-runner/Cargo.toml`
- Create: `crates/executable-runner/build.rs`
- Create: `crates/executable-runner/src/memory_intrinsics.rs`
- Create: `crates/executable-runner/src/cli.rs`
- Create: `crates/executable-runner/src/main.rs`

**Interfaces:**
- Consumes: `linux_host::{HostError, MmapAllocator, image_loader::{SymbolTraceMode, inspect_executable, load_and_run_executable}, syscall::{FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_exit_group, sys_fstat_size, sys_openat, sys_read, sys_write}}`.
- Produces:
  - Binary Linux `#![no_std]` `#![no_main]` `win64-runner` dengan CLI:
    - `win64-runner inspect <path.exe>` (exit `0` jika valid, non-nol jika gagal/argumen salah)
    - `win64-runner run [--trace-symbols] <path.exe>` (exit dengan kode `ExitProcess`, `127` untuk trap simbol hilang, atau non-nol untuk error loader/NTSync/argumen)

- [ ] **Step 1: Buat `crates/executable-runner` dan skrip tes gagal awal via build + smoke test**

  - `crates/executable-runner/Cargo.toml`:
    ```toml
    [package]
    name = "executable-runner"
    version.workspace = true
    edition.workspace = true
    publish.workspace = true

    [[bin]]
    name = "win64-runner"
    path = "src/main.rs"
    test = false

    [dependencies]
    linux-host = { path = "../linux-host" }
    smallvec.workspace = true

    [lints]
    workspace = true
    ```
  - `crates/executable-runner/build.rs`: cetak `cargo:rustc-link-arg-bin=win64-runner=-nostartfiles`, `cargo:rustc-link-arg-bin=win64-runner=-nostdlib`, `cargo:rustc-link-arg-bin=win64-runner=-no-pie`, dan `cargo:rustc-link-arg-bin=win64-runner=-Wl,-e,_start` agar hanya binary `win64-runner` yang di-link sebagai ELF statis tanpa `libc`/`crt1.o`, sementara target `tests/*.rs` tetap memakai linker normal.
  - Buat kerangka awal `cli.rs`, `memory_intrinsics.rs`, dan `main.rs` dengan `cli::parse_args` yang belum diimplementasikan (`Err(CliError::InvalidUsage)`).
  - Buat tes integrasi awal di `crates/executable-runner/tests/end_to_end.rs` (hanya tes CLI & binary hygiene dulu — fixture PE64 ditambahkan di Task 8):
    - `win64_runner_binary_has_no_libc_or_libstd_dynamic_dependencies` *(Review Focus #5)*: jalankan `readelf -d <CARGO_BIN_EXE_win64-runner>` dan pastikan output TIDAK memuat `libc.so` maupun `libstd`.
    - `win64_runner_missing_args_and_unknown_command_exits_nonzero` *(Review Focus #5)*: jalankan tanpa argumen dan dengan argumen `unknown`, verifikasi exit code non-nol dan `stderr` menampilkan petunjuk pemakaian `win64-runner inspect` / `win64-runner run`.
    - `win64_runner_inspect_nonexistent_and_elf_file_exits_nonzero` *(Review Focus #5)*: jalankan `inspect /nonexistent.exe` dan `inspect <CARGO_BIN_EXE_win64-runner>` (file ELF bukan PE64), verifikasi exit code non-nol dan `stderr` jelas tanpa segfault/signal kill.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan awal (RED)**

  Run: `cargo test -p executable-runner`
  Expected: FAIL (atau gagal build/tes sebelum `main.rs` + `memory_intrinsics.rs` + `cli.rs` diimplementasikan penuh).

- [ ] **Step 3: Implementasikan `memory_intrinsics.rs`, `cli.rs`, dan `main.rs`**

  - `memory_intrinsics.rs`: implementasikan 5 intrinsik C-ABI (`memcpy`, `memmove`, `memset`, `memcmp`, `bcmp`) dengan `#[unsafe(no_mangle)] pub unsafe extern "C" fn ...`, komentar Linux kernel-doc, dan komentar `// SAFETY:` pada setiap blok `unsafe` di dalamnya (untuk `memmove`, tangani overlap arah maju dan mundur dengan benar!).
  - `cli.rs`:
    - `pub enum Command<'a> { Inspect { path_nul: &'a [u8] }, Run { path_nul: &'a [u8], trace_mode: SymbolTraceMode } }`
    - `pub fn parse_args<'a>(args: &[&'a [u8]]) -> Result<Command<'a>, &'static str>`:
      - `["inspect", path]` -> `Inspect { path_nul: path }`
      - `["run", path]` -> `Run { path_nul: path, trace_mode: SymbolTraceMode::Disabled }`
      - `["run", "--trace-symbols", path]` atau `["run", path, "--trace-symbols"]` -> `Run { path_nul: path, trace_mode: SymbolTraceMode::Enabled }`
      - Selain itu -> pesan usage ringkas tanpa kata `dolphin`/`shadow`.
      - Catatan: setiap argumen dari `argv` Linux sudah null-terminated; pertahankan slice beserta `\0` untuk `path_nul` saat dilewatkan ke `sys_openat`, dan strip `\0` saat mencocokkan flag/subcommand.
  - `main.rs`:
    - `#![no_std]`, `#![no_main]`, `extern crate alloc;`.
    - `#[global_allocator] static GLOBAL_ALLOCATOR: MmapAllocator = MmapAllocator::new();`
    - `#[panic_handler] fn handle_panic(info: &core::panic::PanicInfo<'_>) -> !` menulis pesan panic ke `FileDescriptor::STANDARD_ERROR` lalu `sys_exit_group(101)`.
    - `#[unsafe(naked)] #[unsafe(no_mangle)] pub unsafe extern "C" fn _start() -> !`:
      ```rust
      core::arch::naked_asm!(
          "mov rdi, [rsp]",
          "lea rsi, [rsp + 8]",
          "and rsp, -16",
          "call {entry}",
          "ud2",
          entry = sym runner_main,
      );
      ```
    - `extern "C" fn runner_main(argc: usize, argv: *const *const u8) -> !`:
      - Konversi `argv[1..argc]` ke `SmallVec<[&[u8]; 8]>` (slice inklusif `\0`), panggil `cli::parse_args`.
      - Baca seluruh file PE64 ke `alloc::vec::Vec<u8>` via `sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0)` + `sys_fstat_size` + `usize::try_from` + loop `sys_read` + `sys_close`.
      - Panggil `inspect_executable(&bytes, FileDescriptor::STANDARD_OUTPUT)` atau `load_and_run_executable(&bytes, trace_mode)`.
      - Cetak `HostError` yang mudah dibaca ke `FileDescriptor::STANDARD_ERROR` saat error dan keluar dengan kode `1` (atau `2` untuk usage error).

- [ ] **Step 4: Jalankan build, test `executable-runner`, Miri, dan Clippy (GREEN)**

  Run:
  ```bash
  cargo build --workspace && \
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: `win64-runner` ter-link bersih tanpa `libc`/`libstd`, semua test PASS, Miri PASS, Clippy PASS 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add Cargo.toml crates/executable-runner/
  git commit -m "feat(executable-runner): add no_std win64-runner binary with _start entry and CLI"
  ```

---

### Task 8: Fixture PE64 Windows Asli (`fixtures/windows-hello/`), Integration Test End-to-End, dan Gerbang Audit Final

**Files:**
- Create: `fixtures/windows-hello/kernel32_minimal.def`
- Create: `fixtures/windows-hello/api_ms_win_core.def`
- Create: `fixtures/windows-hello/hello_minimal.c`
- Create: `fixtures/windows-hello/hello_missing.c`
- Create: `fixtures/windows-hello/hello_runtime.c`
- Create: `fixtures/windows-hello/build_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs`

**Interfaces:**
- Consumes: `win64-runner` binary dari Task 7, toolchain host `llvm-dlltool`, `clang --target=x86_64-pc-windows-msvc`, `lld-link`.
- Produces:
  - 3 fixture PE32+ Windows 64-bit nyata yang dapat dibangun ulang secara deterministik di `fixtures/windows-hello/build/`:
    - `hello_minimal.exe`
    - `hello_missing.exe`
    - `hello_runtime.exe`
  - Suite integration test end-to-end lengkap memverifikasi seluruh 24 simbol Milestone 0, forwarding `api-ms-win-core-*`, `/dev/ntsync` nyata, `inspect`, `--trace-symbols`, dan runtime trap simbol hilang.

- [ ] **Step 1: Buat file `.def`, 3 sumber C PE64 freestanding, dan `build_fixtures.sh`**

  - `kernel32_minimal.def`: `LIBRARY KERNEL32.dll` + `EXPORTS` untuk ke-24 simbol Milestone 0 + `GetVolumeInformationW` (untuk fixture `hello_missing.exe`).
  - `api_ms_win_core.def`: `LIBRARY api-ms-win-core-processthreads-l1-1-0.dll` + `EXPORTS` (`GetCurrentProcessId`) agar forwarding `api-ms-win-core-*` diuji nyata di `hello_runtime.exe`.
  - `hello_minimal.c`: entry `void mainCRTStartup(void)` yang memanggil:
    1. `GetStdHandle((unsigned)-11)` + `WriteFile(stdout, "Hello from Windows PE64!\n", 25, &written, 0)`
    2. `CreateEventW(0, 1, 0, 0)` -> `WaitForSingleObject(ev, 0)` (harus `WAIT_TIMEOUT = 0x102`, jika tidak `ExitProcess(10)`) -> `SetEvent(ev)` -> `WaitForSingleObject(ev, 0xFFFFFFFF)` (harus `WAIT_OBJECT_0 = 0`, jika tidak `ExitProcess(11)`) -> `ResetEvent(ev)` -> `WaitForSingleObject(ev, 0)` (harus `WAIT_TIMEOUT`, jika tidak `ExitProcess(12)`) -> `CloseHandle(ev)`
    3. `ExitProcess(0)`
  - `hello_missing.c`: entry `void mainCRTStartup(void)` yang langsung memanggil `GetVolumeInformationW(0, 0, 0, 0, 0, 0, 0, 0)` lalu `ExitProcess(0)` (tidak akan pernah tercapai karena trap thunk menangkapnya dan keluar `127`).
  - `hello_runtime.c`: entry `void mainCRTStartup(void)` yang menguji seluruh sisa simbol Milestone 0 (100% dari 24 simbol tercakup oleh gabungan `hello_minimal.exe` + `hello_runtime.exe`):
    - `GetStdHandle` + `GetFileType` (harus `2`) + `WriteConsoleW` (string UTF-16LE `L"Runtime OK\n"`)
    - `GetCurrentProcessId` (via `api-ms-win-core-processthreads-l1-1-0.dll`, harus > 0) + `GetCurrentThreadId` (harus > 0)
    - `SetLastError(0x1234)` + `GetLastError()` (harus `0x1234`)
    - `GetProcessHeap` + `HeapAlloc(heap, 0x08, 32)` (cek zero-initialized, tulis sentinel) + `HeapReAlloc(heap, 0x08, p, 128)` (cek sentinel terjaga & tail zero) + `HeapFree(heap, 0, p)`
    - `VirtualAlloc(0, 4096, 0x3000, 0x04)` (tulis/baca) + `VirtualFree(v, 0, 0x8000)`
    - `TlsAlloc` + `TlsSetValue(idx, (void*)0xCAFEBABE)` + `TlsGetValue(idx)` (harus `0xCAFEBABE`) + `TlsFree(idx)`
    - `ExitProcess(0)`
  - `build_fixtures.sh` (`chmod +x`, `set -euo pipefail`):
    - Buat `fixtures/windows-hello/build/`
    - Jalankan `llvm-dlltool -m i386:x86-64 -d kernel32_minimal.def -l build/kernel32_minimal.lib` dan `llvm-dlltool -m i386:x86-64 -d api_ms_win_core.def -l build/api_ms_win_core.lib`
    - Kompilasi tiap `.c` dengan `clang --target=x86_64-pc-windows-msvc -ffreestanding -fno-stack-protector -mno-stack-arg-probe -O2 -c`
    - Link tiap `.obj` dengan `lld-link /subsystem:console /entry:mainCRTStartup /nodefaultlib /dynamicbase /high-entropy-va:no /out:build/<name>.exe build/<name>.obj build/kernel32_minimal.lib` (khusus `hello_runtime.exe`, tempatkan `build/api_ms_win_core.lib` **sebelum** `build/kernel32_minimal.lib` agar `GetCurrentProcessId` pasti terimpor dari `api-ms-win-core-processthreads-l1-1-0.dll`, serta pastikan `.reloc` terbuat berkat `/dynamicbase`).

- [ ] **Step 2: Tambahkan integration test end-to-end di `crates/executable-runner/tests/end_to_end.rs` dan jalankan (RED/verifikasi)**

  Tambahkan fungsi helper yang menjalankan `fixtures/windows-hello/build_fixtures.sh` (sekali per test run via `std::sync::Once`) lalu uji:
  - `win64_runner_inspect_hello_minimal_reports_all_ready`: cek exit `0`, semua impor `READY`, `0 missing`, tanpa kata `dolphin`/`shadow`.
  - `win64_runner_run_hello_minimal_prints_hello_and_exercises_ntsync`: cek exit `0` dan `stdout == "Hello from Windows PE64!\n"`.
  - `win64_runner_inspect_hello_missing_reports_missing_symbol`: cek exit `0`, output memuat `GetVolumeInformationW` berstatus `MISSING` dan `1 missing`.
  - `win64_runner_run_hello_missing_traps_cleanly_with_exit_127`: cek exit code persis `127`, `stderr` memuat `[MISSING] kernel32.dll!GetVolumeInformationW (called from 0x`, dan tidak mati karena sinyal (`SIGSEGV`).
  - `win64_runner_run_hello_runtime_with_trace_exercises_all_handlers`: jalankan `inspect hello_runtime.exe` untuk memastikan `api-ms-win-core-processthreads-l1-1-0.dll` berstatus `READY` (`0 missing`), lalu jalankan `run --trace-symbols hello_runtime.exe`, cek exit `0`, `stdout == "Runtime OK\n"`, dan `stderr` memuat baris `[CALL]` untuk `WriteConsoleW`, `GetFileType`, `GetCurrentProcessId`, `GetCurrentThreadId`, `SetLastError`, `GetLastError`, `GetProcessHeap`, `HeapAlloc`, `HeapReAlloc`, `HeapFree`, `VirtualAlloc`, `VirtualFree`, `TlsAlloc`, `TlsSetValue`, `TlsGetValue`, `TlsFree`, `ExitProcess`.

- [ ] **Step 3: Jalankan skrip build fixture & seluruh integration test**

  Run:
  ```bash
  bash fixtures/windows-hello/build_fixtures.sh && \
  cargo test --workspace
  ```
  Expected: ketiga `.exe` terbentuk (PE32+ x86-64 valid) dan seluruh unit + integration test PASS. Jika ada kegagalan runtime pada salah satu fixture, perbaiki di crate pemiliknya dan tambahkan unit test regresi.

- [ ] **Step 4: Jalankan Gerbang Verifikasi & Audit Final Milestone 0**

  Jalankan seluruh gerbang wajib dari spesifikasi desain:
  ```bash
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo test --workspace && \
  cargo clippy --workspace --all-targets -- -D warnings && \
  ! grep -rnE '#!?\[allow\(' crates/ && \
  ! grep -rnE '\.(unwrap|expect)\(' crates/ && \
  ! grep -rniE 'dolphin|shadow' crates/ Cargo.toml --exclude-dir=target | grep -v 'Copyright (c) budicuy by dolphin developer 2026' && \
  for f in $(find crates -name '*.rs'); do head -n 1 "$f" | grep -Fxq '// Copyright (c) budicuy by dolphin developer 2026' || { echo "MISSING HEADER: $f"; exit 1; }; done
  ```
  Expected: setiap perintah keluar dengan kode `0` — nol UB Miri, nol error test, nol warning Clippy, nol `#[allow(...)]`, nol `.unwrap()`/`.expect()`, nol kata `dolphin`/`shadow` di luar header copyright, dan 100% file `.rs` memiliki header copyright resmi.

- [ ] **Step 5: Commit**

  ```bash
  git add fixtures/windows-hello/ crates/executable-runner/tests/end_to_end.rs
  git commit -m "feat(fixtures): add PE64 Windows test fixtures and end-to-end verification suite"
  ```
