# Dolphin-Shadow Milestone 1 — Wave 1C Implementation Plan (SEH / `.pdata` Unwind Ramping & Audit DXVK Akhir M1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menambahkan dukungan SEH/Unwind x64 ramping berbasis `.pdata` & `UNWIND_INFO` (`RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `RtlCaptureContext`, `AddVectoredExceptionHandler`, `RemoveVectoredExceptionHandler`, software `RaiseException`) — dibuktikan oleh fixture PE64 freestanding `seh_unwind_test.exe` buatan `clang` (dengan `.pdata`/`.xdata` nyata), audit `win64-runner inspect` terhadap DXVK `dxgi.dll`/`d3d11.dll`, dan hook verifikasi opsional `EXTERNAL_WINDOWS_PE_PATH` (`7z.exe` lokal).

**Architecture:** Seluruh parser `.pdata` (`exception.rs`) dan evaluator `UNWIND_INFO` / `unwind_frame` (`unwind.rs`) ditempatkan di crate inti bebas syscall (`portable-executable` dan `windows-runtime`) agar 100% lulus `cargo +nightly miri test`. Host Linux (`linux-host`) menyimpan `pdata_functions` per modul di `module_loader.rs`, mengelola `VectoredHandlerTable` + snapshot dispatch di `seh_host.rs` (dieksekusi di luar `FutexLock<RuntimeState>`), serta menambal 6 handler Wave 1C ke `win64_api.rs` sehingga total simbol naik menjadi **104 simbol** (`WAVE_ONE_C_SYMBOLS`).

**Tech Stack:** Rust `edition = "2024"` (`rustc 1.100.1` stable, `rustc 1.103.0-nightly` + `miri`), `smallvec = { version = "1.16", default-features = false }`, `clang --target=x86_64-pc-windows-msvc` + `llvm-dlltool` + `lld-link` untuk membangun fixture PE64 dengan `.pdata`/`.xdata` nyata di Linux.

**Spec:** `docs/superpowers/specs/2026-12-29-milestone1-dxvk-foundation-design.md`

## Global Constraints

- **Baseline & Isolasi:** Mulai dari commit `336ce5c` (`main`) di `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`. Dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`.
- **Header Copyright & Penamaan:** Baris pertama setiap `.rs` wajib persis `// Copyright (c) budicuy by dolphin developer 2026`. Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, nama binary, `Cargo.toml`, maupun output CLI (kecuali nama folder root dan baris header copyright).
- **Lint Nol-Supresi & Nol `dead_code`:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`, nol `.expect()`, `dead_code = "deny"`, `clippy::all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `too-many-arguments-threshold = 12` di `clippy.toml`. Tidak menambahkan `clippy::pedantic`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):**
  - Struct biner `#[repr(C)]` wajib fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, nol `usize`/`isize`) dengan compile-time `size_of` dan `offset_of!` assertions (`RuntimeFunction` 12B, `UnwindInfoHeader` 4B, `UnwindCode` 2B, `X64ContextSubset` 144B, `ExceptionRecord` 152B, `ExceptionPointers` 16B).
  - Enum deskriptif (`UnwindOp`, `VectoredHandlerOrder`).
  - Konversi & aritmetika aman (`TryFrom`, `from_le_bytes`, `checked_*`), `NonNull<T>`/`NonZero*`, dan strict provenance pointer.
- **Miri & Standar Komentar:** Crate inti (`portable-executable`, `windows-runtime`) wajib lulus `cargo +nightly miri test`. Semua item publik & helper non-trivial memakai Linux kernel-doc; setiap blok `unsafe` wajib diawali `// SAFETY:`.
- **Keamanan Konkurensi:** Seluruh callback Vectored Exception Handler (VEH) dari `RaiseException` **wajib dieksekusi di luar `FutexLock<RuntimeState>`** agar handler aman memanggil API Win64 apa pun.
- **Non-Goals Wave 1C (Opsi 1A yang disetujui):** Ditunda ke M2/bila DXVK membutuhkan: `__C_specific_handler` + `SCOPE_TABLE`, `RtlUnwindEx`, `RtlRestoreContext`, struct `CONTEXT` 1232 byte penuh, serta `rt_sigaction`/`sigaltstack`/`ucontext_t` untuk hardware fault (`SIGSEGV`/`SIGFPE`/`SIGILL`). Tidak ada stub kosong `USER32`/`GDI32`/`ADVAPI32`/`SETUPAPI`/`VERSION`/Wayland/Vulkan di M1.
- **Aturan Binary Eksternal (Opsi 1B + 2A):** Jangan pernah meng-commit `7z.exe` atau binary Windows berhak cipta ke repo. Test otomatis tidak boleh gagal bila `EXTERNAL_WINDOWS_PE_PATH` tidak diset.

## Review Focus

1. **Tabel `.pdata` terpotong, tidak terurut, atau `end_address <= begin_address`:** `parse_exception_directory` wajib menolak ukuran direktori bukan kelipatan `12` atau RVA terpotong; `find_runtime_function` wajib menangani tabel kosong, satu entri, batas tepat `begin_address` (inklusif) dan `end_address` (eksklusif). -> Dikunci di **Task 1**.
2. **`UNWIND_INFO` prolog x64 (`PUSH_NONVOL`, `ALLOC_LARGE` info 0 & 1, `ALLOC_SMALL`, `SET_FPREG`, `SAVE_NONVOL`, `SAVE_NONVOL_FAR`, `SAVE_XMM128`, dan `UNW_FLAG_CHAININFO`):** `unwind_frame` wajib melompati slot kode tambahan dengan tepat (2 atau 3 slot `UNWIND_CODE`), menangani chaining tanpa infinite loop (batas kedalaman `MAX_CHAIN_DEPTH = 16`), dan menolak buffer terpotong atau pembacaan stack gagal (`stack_reader` mengembalikan `None`) tanpa panic/UB. -> Dikunci di **Task 2**.
3. **Urutan pemanggilan & reentransi Vectored Exception Handler (`AddVectoredExceptionHandler` `first != 0` vs `first == 0`, dan `RemoveVectoredExceptionHandler`):** `RaiseException` harus mengambil snapshot daftar handler di dalam `FutexLock`, melepas lock, lalu memanggil handler berurutan hingga salah satu mengembalikan `EXCEPTION_CONTINUE_EXECUTION (-1)`. Handler yang memanggil `RemoveVectoredExceptionHandler` atau `TlsGetValue` di dalam callback tidak boleh deadlock. -> Dikunci di **Task 3**.
4. **`RtlCaptureContext` dan `RtlVirtualUnwind` dengan layout `X64ContextSubset` ramping vs frame asli buatan `clang`:** `seh_unwind_test.exe` wajib benar-benar men-walk minimal 2 frame bersarang (`inner -> outer`) menggunakan `.pdata`/`.xdata` yang dihasilkan `clang` serta mengembalikan `control_pc` di dalam rentang `outer`. -> Dikunci di **Task 3** & **Task 4**.
5. **Audit DXVK nyata (`dxgi.dll`/`d3d11.dll`) dan `EXTERNAL_WINDOWS_PE_PATH`:** `win64-runner inspect` harus berhasil mem-parse penuh direktori `EXPORT`/`IMPORT`/`TLS`/`.pdata` DXVK tanpa crash maupun panic; `EXTERNAL_WINDOWS_PE_PATH` (bila diset) hanya boleh lulus jika `inspect` exit `0` dan `run` exit `0` atau `[MISSING] ...` exit `127` (nol segfault). -> Dikunci di **Task 4**.

---

## Peta File Perubahan Wave 1C

```text
crates/portable-executable/src/
├── error.rs          # Modify: tambah InvalidExceptionDirectory
├── header.rs         # Modify: tambah EXCEPTION_DIRECTORY_INDEX = 3
├── exception.rs      # Create: RuntimeFunction (12B), parse_exception_directory, find_runtime_function
└── lib.rs            # Modify: re-export exception & EXCEPTION_DIRECTORY_INDEX

crates/windows-runtime/src/
├── unwind.rs         # Create: UnwindInfoHeader (4B), UnwindCode (2B), UnwindOp, X64ContextSubset (144B), unwind_frame (Miri-pure)
├── symbol_registry.rs# Modify: tambah 6 simbol Wave 1C (WAVE_ONE_C_SYMBOLS, total 104 simbol)
└── lib.rs            # Modify: re-export unwind & WAVE_ONE_C_SYMBOLS

crates/linux-host/src/
├── module_loader.rs  # Modify: simpan pdata_functions di LoadedImageData + lookup_runtime_function
├── seh_host.rs       # Create: ExceptionRecord (152B), ExceptionPointers (16B), VectoredHandlerTable, dispatch di luar lock
├── win64_api.rs      # Modify: integrasi VectoredHandlerTable, 6 handler Wave 1C, resolve_kernel32_symbol -> wave_one_c()
├── image_loader.rs   # Modify: inspect_executable pakai SymbolRegistry::wave_one_c()
└── lib.rs            # Modify: re-export seh_host

fixtures/windows-m1/
├── kernel32_m1.def   # Modify: tambah 6 ekspor Wave 1C
├── seh_unwind_test.c # Create: fixture .pdata nyata (RtlLookupFunctionEntry, RtlCaptureContext, RtlVirtualUnwind, VEH + RaiseException)
└── build_fixtures.sh # Modify: kompilasi seh_unwind_test.exe

crates/executable-runner/tests/
└── end_to_end.rs     # Modify: E2E seh_unwind_test.exe, audit DXVK opsional, EXTERNAL_WINDOWS_PE_PATH opsional

docs/superpowers/reports/
└── 2026-12-29-milestone1-dxvk-audit.md # Create: ringkasan audit akhir M1 (DXVK ready/missing & daftar simbol M2)
```

---

### Task 1: `portable-executable` — Parser Direktori `.pdata` (`RuntimeFunction`) & Binary Search

**Files:**
- Modify: `crates/portable-executable/src/error.rs`
- Modify: `crates/portable-executable/src/header.rs`
- Create: `crates/portable-executable/src/exception.rs`
- Modify: `crates/portable-executable/src/lib.rs`

**Interfaces:**
- Consumes: `PortableExecutable`, `DataDirectory`, `RelativeVirtualAddress`, `reader::*`.
- Produces:
  - `PortableExecutableError::InvalidExceptionDirectory`.
  - `portable_executable::header::EXCEPTION_DIRECTORY_INDEX: usize = 3`.
  - `portable_executable::exception`:
    - `#[repr(C)] pub struct RuntimeFunction { pub begin_address: RelativeVirtualAddress, pub end_address: RelativeVirtualAddress, pub unwind_data: RelativeVirtualAddress }` (`const` assert `size_of == 12`, `offset_of!(end_address) == 4`, `offset_of!(unwind_data) == 8`).
    - `impl PortableExecutable<'_> { pub fn parse_exception_directory(&self) -> Result<SmallVec<[RuntimeFunction; 32]>, PortableExecutableError>; }`
    - `pub fn find_runtime_function(functions: &[RuntimeFunction], rva: RelativeVirtualAddress) -> Option<RuntimeFunction>;`

- [ ] **Step 1: Tulis stub & unit test gagal (RED) di `exception.rs`**

  Uji di bawah Miri (tanpa `.unwrap()`/`.expect()`):
  - `parse_exception_directory_extracts_valid_runtime_functions` *(Review Focus #1)*: bangun PE sintetis dengan 3 `RUNTIME_FUNCTION` terurut (36 byte), verifikasi nilai `begin_address`, `end_address`, `unwind_data`.
  - `parse_exception_directory_missing_returns_empty_vec`.
  - `parse_exception_directory_rejects_unaligned_size_and_inverted_range` *(Review Focus #1)*: uji `size = 10` (bukan kelipatan 12) dan `end_address <= begin_address` → `Err(InvalidExceptionDirectory)`.
  - `find_runtime_function_handles_empty_boundaries_and_missing_rva` *(Review Focus #1)*: uji slice kosong, tepat di `begin_address` (ketemu), `end_address - 1` (ketemu), tepat di `end_address` (`None`), dan di celah antar fungsi (`None`).

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p portable-executable -- exception`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `exception.rs` dan re-export di `lib.rs`**

  - `parse_exception_directory`: validasi `dir.size % 12 == 0`; baca per 12 byte memakai `read_u32_le`; validasi `end_address > begin_address`; urutkan hanya jika perlu (atau pertahankan/urutkan `sort_unstable_by_key(|f| f.begin_address.as_u32())` untuk menjamin invarian binary search!).
  - `find_runtime_function`: binary search dengan `partition_point` atau loop `low/high` bebas overflow; cocok bila `rva >= f.begin_address && rva < f.end_address`.

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**

  Run: `cargo test -p portable-executable && cargo +nightly miri test -p portable-executable && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/portable-executable/
  git commit -m "feat(portable-executable): add PE32+ .pdata exception directory parser and binary search"
  ```

---

### Task 2: `windows-runtime` — Parser `UNWIND_INFO`, Evaluator `unwind_frame`, & `WAVE_ONE_C_SYMBOLS` (104 Simbol)

**Files:**
- Create: `crates/windows-runtime/src/unwind.rs`
- Modify: `crates/windows-runtime/src/symbol_registry.rs`
- Modify: `crates/windows-runtime/src/lib.rs`

**Interfaces:**
- Consumes: `portable_executable::VirtualAddress`, `smallvec::SmallVec`.
- Produces:
  - `windows_runtime::unwind`:
    - `pub const UNW_FLAG_CHAININFO: u8 = 0x04;`
    - `#[repr(C)] pub struct UnwindInfoHeader { pub version_and_flags: u8, pub size_of_prolog: u8, pub count_of_codes: u8, pub frame_register_and_offset: u8 }` (`const` assert `size_of == 4`).
    - `#[repr(C)] pub struct UnwindCode { pub code_offset: u8, pub unwind_op_and_info: u8 }` (`const` assert `size_of == 2`).
    - `pub enum UnwindOp { PushNonVol, AllocLarge, AllocSmall, SetFrameReg, SaveNonVol, SaveNonVolFar, SaveXmm128, SaveXmm128Far, PushMachFrame, Unknown(u8) }`
    - `#[repr(C)] pub struct X64ContextSubset` (`rax`, `rcx`, `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8..r15`, `rip`, `eflags` — 18 field `u64`, `const` assert `size_of == 144`, `offset_of!(rsp) == 32`, `offset_of!(rbp) == 40`, `offset_of!(rip) == 128`).
    - `pub enum UnwindError { TruncatedInfo, UnsupportedVersion(u8), UnsupportedOpcode(u8), StackReadFailed, ChainLimitExceeded }`
    - `pub fn parse_unwind_header(bytes: &[u8]) -> Result<UnwindInfoHeader, UnwindError>;`
    - `pub fn unwind_frame_with_chain<F, C>(unwind_bytes: &[u8], stack_reader: &F, chain_resolver: &C, context: &mut X64ContextSubset) -> Result<VirtualAddress, UnwindError>` di mana `F: Fn(u64) -> Option<u64>`, `C: Fn(u32, u32, u32) -> Option<&'a [u8]>` (atau trait/slice sederhana agar bebas lifetime rumit: gunakan `pub fn unwind_frame(unwind_bytes: &[u8], stack_reader: impl Fn(u64) -> Option<u64>, context: &mut X64ContextSubset) -> Result<(VirtualAddress, Option<portable_executable::RuntimeFunction>), UnwindError>` sehingga caller host yang menangani `UNW_FLAG_CHAININFO` dengan loop batas `MAX_CHAIN_DEPTH = 16` — jauh lebih sederhana, nol lifetime rumit, tetap 100% Miri-pure!).
  - `symbol_registry.rs`:
    - 6 varian baru `SymbolId`: `RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `RtlCaptureContext`, `AddVectoredExceptionHandler`, `RemoveVectoredExceptionHandler`, `RaiseException`.
    - `pub const WAVE_ONE_C_SYMBOLS: [SymbolEntry; 104]` dan `SymbolRegistry::wave_one_c()`.

- [ ] **Step 1: Tulis stub & unit test gagal (RED) di `unwind.rs` dan `symbol_registry.rs`**

  Uji di bawah Miri (tanpa `.unwrap()`/`.expect()`):
  - `unwind_frame_handles_push_nonvol_alloc_small_and_pops_return_address` *(Review Focus #2)*: prolog `push rbp; push rbx; sub rsp, 0x20` → verifikasi `rbx`, `rbp`, `rsp`, dan `rip` kembali ke nilai pemanggil yang benar.
  - `unwind_frame_handles_alloc_large_info_zero_and_one_plus_save_nonvol_and_xmm` *(Review Focus #2)*: verifikasi ukuran frame untuk `ALLOC_LARGE` info=0 (1 slot × 8) & info=1 (2 slot `u32`), `SAVE_NONVOL` (membaca slot `rsp + scaled_offset`), dan melewati `SAVE_XMM128` (2 slot tambahan).
  - `unwind_frame_returns_chained_runtime_function_when_chaininfo_set` *(Review Focus #2)*: `UNW_FLAG_CHAININFO` mengembalikan `Some(RuntimeFunction)` di akhir array `UNWIND_CODE` (dengan padding genap!).
  - `unwind_frame_rejects_truncated_info_bad_version_and_failed_stack_read` *(Review Focus #2)*.
  - `symbol_registry_resolves_all_one_hundred_four_wave_one_c_symbols`.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p windows-runtime -- unwind symbol_registry`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `unwind.rs`, `symbol_registry.rs`, dan re-export di `lib.rs`**

  - Gunakan indeks register x64 resmi (`0=rax, 1=rcx, 2=rdx, 3=rbx, 4=rsp, 5=rbp, 6=rsi, 7=rdi, 8..15=r8..r15`).
  - Saat `UNW_FLAG_CHAININFO` (`flags & 0x04 != 0`), align indeks akhir `count_of_codes` ke genap (`(count + 1) & !1`), baca 12 byte `RuntimeFunction` berikutnya, dan kembalikan `(VirtualAddress::new(0), Some(chained_rf))` tanpa mem-pop return address sampai frame induk selesai!
  - Untuk frame non-chain: setelah seluruh opcode diterapkan, baca return address dari `stack_reader(context.rsp)` (gagal → `Err(StackReadFailed)`), lalu naikkan `context.rsp = context.rsp.checked_add(8)?` dan perbarui `context.rip = ret_addr`.
  - Pertahankan `MILESTONE_ZERO_SYMBOLS` (24), `WAVE_ONE_A_SYMBOLS` (69), dan `WAVE_ONE_B_SYMBOLS` (98) tetap utuh untuk regresi test lama.

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**

  Run: `cargo test -p windows-runtime && cargo +nightly miri test -p windows-runtime && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/windows-runtime/
  git commit -m "feat(windows-runtime): add Miri-pure x64 UNWIND_INFO evaluator, X64ContextSubset, and 104-symbol Wave 1C registry"
  ```

---

### Task 3: `linux-host` — `.pdata` Module Lookup, `seh_host.rs` (VEH + `RaiseException`), & 6 Handler Wave 1C

**Files:**
- Modify: `crates/linux-host/src/module_loader.rs`
- Create: `crates/linux-host/src/seh_host.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/image_loader.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: Task 1 (`RuntimeFunction`, `parse_exception_directory`, `find_runtime_function`), Task 2 (`X64ContextSubset`, `unwind_frame`, `WAVE_ONE_C_SYMBOLS`).
- Produces:
  - `module_loader.rs`:
    - `LoadedImageData` menyimpan `pdata_functions: Vec<RuntimeFunction>`.
    - `ModuleLoader::lookup_runtime_function(&self, control_pc: VirtualAddress) -> Option<(RuntimeFunction, ModuleHandle)>`.
  - `seh_host.rs`:
    - `pub const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;`
    - `pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;`
    - `pub const EXCEPTION_MAXIMUM_PARAMETERS: usize = 15;`
    - `#[repr(C)] pub struct ExceptionRecord { pub exception_code: u32, pub exception_flags: u32, pub exception_record: u64, pub exception_address: u64, pub number_parameters: u32, pub padding0: u32, pub exception_information: [u64; 15] }` (`const` assert `size_of == 152`).
    - `#[repr(C)] pub struct ExceptionPointers { pub exception_record: u64, pub context_record: u64 }` (`const` assert `size_of == 16`).
    - `pub type VectoredExceptionHandlerFn = extern "win64" fn(*mut ExceptionPointers) -> i32;`
    - `pub enum VectoredHandlerOrder { Append, Prepend }`
    - `pub struct VectoredHandlerTable` (`new`, `add(order, handler) -> u64`, `remove(handle) -> bool`, `snapshot(&self) -> SmallVec<[VectoredExceptionHandlerFn; 16]>`).
    - `pub fn dispatch_vectored_handlers(handlers: &[VectoredExceptionHandlerFn], pointers: *mut ExceptionPointers) -> i32;`
  - `win64_api.rs`:
    - `RuntimeState` memiliki `vectored_handlers: VectoredHandlerTable`.
    - `resolve_kernel32_symbol` memakai `SymbolRegistry::wave_one_c()`.
    - 6 handler baru `extern "win64"`:
      - `win64_rtl_lookup_function_entry(control_pc: u64, image_base_out: *mut u64, _history_table: *mut u8) -> *const RuntimeFunction`
      - `win64_rtl_virtual_unwind(_handler_type: u32, image_base: u64, control_pc: u64, function_entry: *const RuntimeFunction, context_record: *mut X64ContextSubset, handler_data: *mut u64, establisher_frame: *mut u64, _context_pointers: *mut u8) -> u64`
      - `win64_rtl_capture_context(context_record: *mut X64ContextSubset)` (naked/inline asm snapshot GPR + `rsp` pemanggil + return `rip` pemanggil!)
      - `win64_add_vectored_exception_handler(first: u32, handler: Option<VectoredExceptionHandlerFn>) -> u64`
      - `win64_remove_vectored_exception_handler(handle: u64) -> u32`
      - `win64_raise_exception(exception_code: u32, exception_flags: u32, num_args: u32, args: *const u64)`
  - `image_loader.rs`: `inspect_executable` memakai `SymbolRegistry::wave_one_c()`.

- [ ] **Step 1: Tulis stub & unit test gagal (RED) di `seh_host.rs` dan `win64_api.rs`**

  - `seh_host_vectored_handler_order_prepend_append_and_remove_succeeds` *(Review Focus #3)*: daftarkan handler `A` (`Append`), `B` (`Prepend`), `C` (`Append`) → snapshot berurutan `[B, A, C]`; hapus `B` → `[A, C]`; hapus ganda → `false`.
  - `seh_host_dispatch_stops_at_continue_execution_and_runs_lock_free` *(Review Focus #3)*.
  - `win64_api_handler_address_covers_all_one_hundred_four_wave_one_c_symbols_uniquely`.

- [ ] **Step 2: Run RED verification**

  Run: `cargo test -p linux-host -- seh_host win64_api`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan perubahan di `module_loader.rs`, `seh_host.rs`, `win64_api.rs`, `image_loader.rs`, dan `lib.rs`**

  - Pada `module_loader.rs`: `lookup_runtime_function` mencari `LoadedImageData` yang mencakup `control_pc`, hitung `rva = control_pc - handle`, lalu panggil `find_runtime_function(&img.pdata_functions, rva)`. Pada `win64_rtl_lookup_function_entry`, kembalikan pointer langsung ke elemen `RuntimeFunction` di dalam `.pdata` yang sudah terpetakan di memori image (sehingga pointer tetap valid selama modul masih dimuat dan tidak bergantung pada borrow `FutexLock`!).
  - Pada `win64_rtl_virtual_unwind`: ikuti rantai `UNW_FLAG_CHAININFO` hingga batas `MAX_CHAIN_DEPTH = 16`, baca `unwind_data` langsung dari `image_base + rva` (batas ukuran dicek terhadap `image_size` dari `module_loader`!), set `*establisher_frame = context.rsp` sebelum/sesuai hasil prolog, dan set `*handler_data = 0`.
  - Pada `win64_rtl_capture_context`: gunakan `#[unsafe(naked)]` atau helper asm yang merekam `rsp` asli pemanggil (`lea rax, [rsp+8]`), return address pemanggil (`[rsp]`), serta seluruh GPR `rax..r15` ke `X64ContextSubset` (tanpa merusak callee-saved register ABI Win64!).
  - Pada `win64_raise_exception`: bangun `ExceptionRecord` (salin `min(num_args, 15)` argumen) + `X64ContextSubset` + `ExceptionPointers` di stack, ambil snapshot `vectored_handlers.snapshot()` di bawah `FutexLock`, **lepaskan lock**, lalu panggil `dispatch_vectored_handlers`.

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**

  Run: `cargo test -p linux-host -- seh_host win64_api module_loader && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/
  git commit -m "feat(linux-host): add .pdata lookup, VectoredHandlerTable, and Wave 1C SEH/unwind handlers"
  ```

---

### Task 4: Fixture PE64 `seh_unwind_test.exe`, Audit DXVK Akhir M1, & Hook `EXTERNAL_WINDOWS_PE_PATH`

**Files:**
- Modify: `fixtures/windows-m1/kernel32_m1.def`
- Create: `fixtures/windows-m1/seh_unwind_test.c`
- Modify: `fixtures/windows-m1/build_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs`
- Create: `docs/superpowers/reports/2026-12-29-milestone1-dxvk-audit.md`

**Interfaces:**
- Consumes: seluruh 104 simbol `WAVE_ONE_C_SYMBOLS` via `win64-runner`.
- Produces: fixture `fixtures/windows-m1/build/seh_unwind_test.exe`, laporan audit DXVK akhir M1, dan verifikasi penuh seluruh kriteria M1.

- [ ] **Step 1: Tambahkan 6 ekspor Wave 1C ke `kernel32_m1.def`, tulis `seh_unwind_test.c`, dan perbarui `build_fixtures.sh`**

  `seh_unwind_test.c` wajib mencetak `PASS` per sub-uji dan `exit(0)`:
  1. `RtlLookupFunctionEntry` pada alamat fungsi `inner_frame` & `outer_frame` (verifikasi `image_base` cocok dan `function_entry` non-null dengan `begin <= pc < end`) *(Review Focus #4)*.
  2. `RtlCaptureContext` + `RtlVirtualUnwind` berjalan dari `inner_frame` kembali ke `outer_frame` menggunakan `.pdata`/`.xdata` asli buatan `clang` (verifikasi `ctx.rip` berada di dalam `[outer_fn.begin, outer_fn.end)`) *(Review Focus #4)*.
  3. `AddVectoredExceptionHandler(1, veh_first)` + `AddVectoredExceptionHandler(0, veh_second)` + software `RaiseException(0xE0001234, ...)` → verifikasi `veh_first` dipanggil lebih dulu, dapat membaca `exception_code` & parameter, memanggil `TlsGetValue` di dalam callback tanpa deadlock, dan mengembalikan `EXCEPTION_CONTINUE_EXECUTION (-1)` sehingga `mainCRTStartup` melanjutkan eksekusi normal *(Review Focus #3)*.
  4. `RemoveVectoredExceptionHandler` menghapus kedua handler dengan sukses.
  5. Pastikan `build_fixtures.sh` mengompilasi `seh_unwind_test.c` **tanpa** `-fno-unwind-tables` agar `.pdata` & `.xdata` benar-benar dihasilkan `clang`.

- [ ] **Step 2: Tambahkan E2E test di `crates/executable-runner/tests/end_to_end.rs`**

  - `wave_one_c_seh_unwind_fixture_succeeds` (exit `0`, verifikasi `PASS PDATA_LOOKUP`, `PASS VIRTUAL_UNWIND`, `PASS VEH_RAISE`, `SEH_UNWIND_OK`).
  - `wave_one_c_dxvk_inspect_audit_reports_readiness` *(Review Focus #5)*: bila `/home/budicuy/Faugus/stella-sora/drive_c/windows/system32/dxgi.dll` dan `d3d11.dll` ada, jalankan `win64-runner inspect`, assert exit `0`, assert `Summary:` ada dan bebas `dolphin`/`shadow`; bila tidak ada, keluar awal bersih.
  - `wave_one_c_external_windows_pe_smoke_check` *(Review Focus #5)*: bila env `EXTERNAL_WINDOWS_PE_PATH` diset (mis. `7z.exe` lokal), assert `inspect` exit `0` tanpa crash, dan `run` exit `0` atau exit `127` dengan baris `[MISSING] ` di `stderr` (nol segfault!).

- [ ] **Step 3: Bangun fixture dan jalankan seluruh gerbang verifikasi Wave 1C**

  Run:
  ```bash
  bash fixtures/windows-m1/build_fixtures.sh && \
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings && \
  cargo build --release -p executable-runner
  ```
  Expected: seluruh test PASS, 0 UB/leak Miri, 0 warning Clippy, `win64-runner` ELF64 statis murni tanpa `libc`/`libstd`.

- [ ] **Step 4: Ukur audit DXVK akhir M1 dan tulis `docs/superpowers/reports/2026-12-29-milestone1-dxvk-audit.md`**

  Jalankan `./target/release/win64-runner inspect` terhadap `dxgi.dll` dan `d3d11.dll` asli, catat tabel perbandingan progres **M0 → Wave 1A → Wave 1B → Wave 1C** beserta daftar simbol/DLL sisa (`KERNEL32.dll` tersisa, `msvcrt.dll` tersisa, `USER32.dll`, `GDI32.dll`, `ADVAPI32.dll`, `SETUPAPI.dll`, `VERSION.dll`) dan catatan keputusan M2 (Jembatan Vulkan opsi (a) vs (b) + Wayland-only).

- [ ] **Step 5: Commit**

  ```bash
  git add fixtures/windows-m1/kernel32_m1.def fixtures/windows-m1/seh_unwind_test.c fixtures/windows-m1/build_fixtures.sh crates/executable-runner/tests/end_to_end.rs docs/superpowers/reports/2026-12-29-milestone1-dxvk-audit.md
  git commit -m "test(m1-wave1c): add seh_unwind_test PE64 fixture, E2E checks, and final M1 DXVK readiness audit"
  ```

---

## Kriteria Selesai Wave 1C (dan Penutupan Milestone 1)
- Seluruh 4 task selesai, terverifikasi hijau, dan di-commit rapi di `main` (`Dolphin-Shadow`).
- Seluruh test M0, Wave 1A, Wave 1B, dan Wave 1C lulus; Miri 0 UB/leak; Clippy `-D warnings` 0 warning; audit statis `AGENTS.md` bersih.
- `win64-runner` tetap `#![no_std]` statis murni tanpa `libc`/`libstd`.
- Laporan audit DXVK akhir M1 ter-commit sebagai acuan resmi pembukaan brainstorming **Milestone 2** (Wayland + jembatan `libvulkan.so.1` / `vulkan-1.dll` + DXVK segitiga DX11).
