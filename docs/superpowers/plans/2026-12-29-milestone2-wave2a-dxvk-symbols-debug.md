# Dolphin-Shadow Milestone 2 — Wave 2A Implementation Plan (Perkakas Debug, `CONTEXT` 1232B, & 91 Simbol DXVK Non-Grafis)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup seluruh **91 simbol impor unik non-grafis** milik DXVK `dxgi.dll` dan `d3d11.dll` (`KERNEL32` 21, `msvcrt` 57, `ADVAPI32` 6, `SETUPAPI` 4, `VERSION` 3 → total **195 simbol**), memigrasikan batas SEH ke **`CONTEXT` 1232B penuh + `RtlUnwindEx` frame-only** (Keputusan 1A), serta menambahkan **crash backtrace simbolik (`rt_sigaction` + `sigaltstack`)** dan filter **`--trace-module=<daftar>`**.

**Architecture:** Seluruh tipe ABI & logika bebas syscall (`X64Context` 1232B, `TraceFilter`, `WAVE_TWO_A_SYMBOLS` 195 simbol, dan helper `msvcrt` memori/string murni) hidup di `windows-runtime` agar 100% Miri-verified. `linux-host` menambahkan `crash_handler.rs` (async-signal-safe, snapshot tabel modul bebas `FutexLock`), syscall Linux minimal (`rt_sigaction`, `sigaltstack`, `unlinkat`, `sched_yield`, `clock_gettime(CLOCK_REALTIME)`), modul `dxvk_support_api.rs` (`ADVAPI32.dll`, `SETUPAPI.dll`, `VERSION.dll` builtin via `BuiltinModuleRegistry`), serta memperluas `msvcrt_api.rs` dan `win64_api.rs`. `executable-runner` menambahkan flag CLI `--trace-module`.

**Tech Stack:** Rust `edition = "2024"` (`rustc 1.100.1` stable, `nightly` + `miri`), `smallvec = { version = "1.16", default-features = false }`, `clang --target=x86_64-pc-windows-msvc` + `llvm-dlltool` + `lld-link` untuk fixture PE64.

**Spec:** `docs/superpowers/specs/2026-12-29-milestone2-dxvk-wayland-design.md`

## Global Constraints

- **Baseline & Isolasi:** Mulai dari commit `bcdcfe3` (`main`) di `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`. Dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`.
- **4 Crate Inti Tetap `#![no_std]` Tanpa `libc`:** Tidak ada `std`, `libc`, `libvulkan`, maupun `libwayland-client` di `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner`. `crates/wayland-runner` baru dibuat di **Wave 2B**.
- **Header Copyright & Penamaan (`AGENTS.md` §2):** Baris pertama setiap `.rs` wajib persis `// Copyright (c) budicuy by dolphin developer 2026`. Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, nama binary, `Cargo.toml`, komentar non-header, maupun output CLI.
- **Lint Nol-Supresi (`AGENTS.md` §3):** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`, nol `.expect()`, `dead_code = "deny"`, `clippy::all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `too-many-arguments-threshold = 12`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Semua struct `#[repr(C)]` fixed-width dengan compile-time `size_of` / `offset_of!` asserts (`X64Context` 1232B, `SignalAction` 32B, `SigAltStack` 24B, `SystemInfoLayout` 48B, `TimeZoneInformation` 172B, `FileTime` 8B, `Luid` 8B). Tanpa `usize`/`isize` di struct ABI/`extern "win64"`. Gunakan `TryFrom`, `from_le_bytes`, `checked_*`, `NonNull`, dan strict provenance.
- **Miri & Komentar:** `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test`. Dokumentasi Linux kernel-doc + `// SAFETY:` di atas setiap blok `unsafe`.
- **Keputusan 1A & Duplikat Impor:** Migrasikan **seluruh** batas `extern "win64"` SEH (`RtlCaptureContext`, `RtlVirtualUnwind`, `RtlUnwindEx`, `RaiseException`, `ExceptionPointers`, `seh_unwind_test.c`) ke `X64Context` 1232B penuh (nol pencampuran 144B vs 1232B). Jangan mengasumsikan simbol impor unik (`_fileno` muncul 2× di `dxgi.dll` dan `d3d11.dll`).
- **Target DXVK Akhir Wave 2A:** `dxgi.dll` → **`161 ready, 38 missing`** (sisa `USER32` 25 + `GDI32` 13); `d3d11.dll` → **`157 ready, 43 missing`** (sisa `USER32` 21 + `GDI32` 21 + `dxgi.dll!CreateDXGIFactory1` 1).

## Review Focus

1. **Migrasi layout `X64Context` 1232B (Keputusan 1A):** Salah satu offset (`ContextFlags=0x30`, `Rax=0x78`, `Rsp=0x98`, `Rbp=0xA0`, `Rip=0xF8`, `Xmm0=0x1A0`, `Xmm15=0x290`) yang meleset 4–8 byte akan diam-diam merusak register pada DXVK dan `seh_unwind_test.exe`. -> Dikunci oleh `const` `offset_of!` asserts & `seh_unwind_test.exe` di **Task 1** & **Task 5**.
2. **`TraceFilter` pada `--trace-module=DXGI,d3d11.dll` dan argumen CLI rusak:** Huruf besar/kecil, sufiks `.dll`, spasi atau daftar kosong (`--trace-module=`), dan kombinasi duplikat dengan `--trace-symbols` harus ditangani tegas tanpa panic. -> Dikunci di **Task 1** & **Task 5**.
3. **Async-signal-safety di `crash_handler.rs`:** Saat `SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS` terjadi (termasuk bila thread sedang memegang `FutexLock<RuntimeState>`!), handler **dilarang** mengambil `FutexLock`, mengalokasikan heap, atau memakai formatter yang berpotensi panik; hanya baca snapshot modul atomik/lock-free, tulis langsung ke `stderr` via `sys_write`, lalu `sys_exit_group(128 + sig)`. -> Dikunci di **Task 2**.
4. **Duplikat impor (`_fileno` muncul 2× di DXVK) & fungsi `msvcrt` string/memori overlap (`memmove` vs `memcpy`):** Kedua slot IAT `_fileno` wajib tertambal dengan benar; `memmove` wajib aman untuk rentang sumber/tujuan yang saling tumpang tindih; `strtoul`/`_strtoui64` wajib menangani overflow, basis `0`/`10`/`16`, dan `endptr`. -> Dikunci di **Task 3**.
5. **`RtlUnwindEx` non-local transfer & modul builtin `ADVAPI32`/`SETUPAPI`/`VERSION`:** `RtlUnwindEx` wajib memulihkan callee-saved register dari frame hasil unwind dan mentransfer kontrol ke `TargetIp` dengan `ReturnValue` di `rax`; key registry tak dikenal di `ADVAPI32` wajib mengembalikan `ERROR_FILE_NOT_FOUND` (2) bersih; `SetupDiGetClassDevsW` mengembalikan `INVALID_HANDLE_VALUE` bersih tanpa crash. -> Dikunci di **Task 4** & **Task 5**.

---

## Daftar Lengkap 91 Simbol Unik Baru Wave 2A (104 + 91 = 195 Simbol)

- **`kernel32.dll` (21):** `DeleteFileW`, `DeviceIoControl`, `FormatMessageA`, `GetModuleFileNameA`, `GetSystemDirectoryA`, `GetSystemInfo`, `GetSystemTimeAsFileTime`, `GetTempFileNameW`, `GetTempPathW`, `GetTimeZoneInformation`, `IsDBCSLeadByteEx`, `LocalFree`, `ProcessIdToSessionId`, `ResumeThread`, `RtlUnwindEx`, `SetThreadPriority`, `SleepConditionVariableCS`, `SwitchToThread`, `TryEnterCriticalSection`, `WaitForSingleObjectEx`, `WideCharToMultiByte`.
- **`msvcrt.dll` (57):** `___lc_codepage_func`, `___mb_cur_max_func`, `__iob_func`, `__setusermatherr`, `_amsg_exit`, `_fdopen`, `_filelengthi64`, `_fileno`, `_get_osfhandle`, `_lseeki64`, `_read`, `_strtoui64`, `_wfopen_s`, `_write`, `fgetpos`, `fputc`, `fputs`, `fputwc`, `fseek`, `fsetpos`, `ftell`, `fwprintf`, `getc`, `getenv`, `getwc`, `iswctype`, `ldexp`, `localeconv`, `memchr`, `memcmp`, `memcpy`, `memmove`, `memset`, `putc`, `putwc`, `setlocale`, `setvbuf`, `strchr`, `strcmp`, `strcoll`, `strerror`, `strftime`, `strlen`, `strncmp`, `strncpy`, `strtoul`, `strxfrm`, `towlower`, `towupper`, `ungetc`, `ungetwc`, `vfprintf`, `wcscmp`, `wcscoll`, `wcsftime`, `wcslen`, `wcsxfrm`.
- **`advapi32.dll` (6):** `AllocateLocallyUniqueId`, `RegCloseKey`, `RegNotifyChangeKeyValue`, `RegOpenKeyExA`, `RegQueryValueExA`, `RegQueryValueExW`.
- **`setupapi.dll` (4):** `SetupDiEnumDeviceInterfaces`, `SetupDiGetClassDevsW`, `SetupDiGetDeviceInterfaceDetailW`, `SetupDiOpenDevRegKey`.
- **`version.dll` (3):** `GetFileVersionInfoA`, `GetFileVersionInfoSizeA`, `VerQueryValueA`.

---

## Peta File Perubahan Wave 2A

```text
crates/windows-runtime/src/
├── unwind.rs          # Modify: tambah X64Context (1232B, align(16)) + offset_of! asserts, adaptasi unwind_frame(_at_offset) ke trait ContextRegs / X64Context
├── trace_filter.rs    # Create: TraceFilter (Disabled | All | Modules) Miri-pure + parsing --trace-module=<csv>
├── crt_helpers.rs     # Create: helper murni Miri-verified (mem/str/wcs/strtoul/_strtoui64/ldexp/locale "C")
├── symbol_registry.rs # Modify: tambah 91 varian SymbolId + WAVE_TWO_A_SYMBOLS (195 simbol) + canonicalize API-set bila perlu
└── lib.rs             # Modify: re-export X64Context, TraceFilter, crt_helpers, WAVE_TWO_A_SYMBOLS

crates/linux-host/src/
├── syscall.rs         # Modify: tambah sys_rt_sigaction, sys_sigaltstack, sys_unlinkat, sys_sched_yield, sys_clock_gettime_realtime_ns
├── crash_handler.rs   # Create: snapshot tabel modul lock-free + sigaltstack + SIGSEGV/SIGILL/SIGFPE/SIGBUS backtrace (<mod>+0xRVA + register)
├── dxvk_support_api.rs# Create: builtin resolver & handler untuk ADVAPI32.dll (6), SETUPAPI.dll (4), VERSION.dll (3)
├── msvcrt_api.rs      # Modify: tambah 57 handler msvcrt.dll DXVK + IOB_TABLE (__iob_func) + switch ke wave_two_a()
├── win64_api.rs       # Modify: migrasi SEH ke X64Context 1232B + RtlUnwindEx + 20 handler KERNEL32 baru + TraceFilter + builtin handles baru
├── module_loader.rs   # Modify: publikasikan snapshot tabel modul ke crash_handler saat image dipetakan
├── image_loader.rs    # Modify: pasang crash handler, terima TraceFilter, registrasi advapi32/setupapi/version, inspect pakai wave_two_a()
└── lib.rs             # Modify: re-export crash_handler, dxvk_support_api, TraceFilter

crates/executable-runner/src/
├── cli.rs             # Modify: tambah flag --trace-module=<daftar>
└── main.rs            # Modify: teruskan TraceFilter ke load_and_run_executable

fixtures/windows-m1/
├── kernel32_m1.def    # Modify: tambah ekspor baru Wave 2A untuk uji fixture
├── msvcrt_m1.def      # Modify: tambah ekspor msvcrt uji Wave 2A
├── seh_unwind_test.c  # Modify: migrasikan struct context ke 1232B X64Context + uji RtlUnwindEx
├── wave2a_dxvk_prep_test.c # Create: fixture menguji KERNEL32 baru, msvcrt baru, ADVAPI32/SETUPAPI/VERSION, dan duplikat call
└── build_fixtures.sh  # Modify: kompilasi wave2a_dxvk_prep_test.exe

crates/executable-runner/tests/
└── end_to_end.rs      # Modify: uji wave2a_dxvk_prep_test.exe, --trace-module, crash backtrace simbolik, dan audit DXVK 161/38 & 157/43
```

---

### Task 1: `windows-runtime` — `X64Context` (1232B), `TraceFilter`, `crt_helpers.rs`, & `WAVE_TWO_A_SYMBOLS` (195 Simbol)

**Files:**
- Modify: `crates/windows-runtime/src/unwind.rs`
- Create: `crates/windows-runtime/src/trace_filter.rs`
- Create: `crates/windows-runtime/src/crt_helpers.rs`
- Modify: `crates/windows-runtime/src/symbol_registry.rs`
- Modify: `crates/windows-runtime/src/lib.rs`

**Interfaces:**
- Consumes: `portable_executable::{RuntimeFunction, RelativeVirtualAddress, VirtualAddress}`.
- Produces:
  - `unwind.rs`: `#[repr(C, align(16))] pub struct X64Context` (1232B) dengan `const` assertions: `size_of == 1232`, `align_of == 16`, `offset_of!(context_flags) == 0x30`, `offset_of!(eflags) == 0x44`, `offset_of!(rax) == 0x78`, `offset_of!(rcx) == 0x80`, `offset_of!(rdx) == 0x88`, `offset_of!(rbx) == 0x90`, `offset_of!(rsp) == 0x98`, `offset_of!(rbp) == 0xA0`, `offset_of!(rsi) == 0xA8`, `offset_of!(rdi) == 0xB0`, `offset_of!(r8) == 0xB8`, `offset_of!(r15) == 0xF0`, `offset_of!(rip) == 0xF8`, `offset_of!(xmm0) == 0x1A0`, `offset_of!(xmm15) == 0x290`, dan `CONTEXT_FULL` (`0x0010_000B`). `unwind_frame` & `unwind_frame_at_offset` menerima `&mut X64Context` (atau helper `read_reg`/`write_reg` internal). *(Hapus `X64ContextSubset` agar nol `dead_code` dan nol pencampuran layout 144B vs 1232B!)*
  - `trace_filter.rs`: `pub enum TraceFilter { Disabled, All, Modules(SmallVec<[SmallVec<[u8; 32]>; 8]>) }` dengan `TraceFilter::parse_modules(csv: &str) -> Result<Self, &'static str>` dan `TraceFilter::matches(&self, library: &str) -> bool`.
  - `crt_helpers.rs`: fungsi murni `parse_u64_base(bytes: &[u8], base: u32) -> (u64, usize, bool)` (mengembalikan `(value, consumed, overflow)`), `ldexp_f64(value: f64, exp: i32) -> f64`, `ascii_to_lower_u16(ch: u16) -> u16`, `ascii_to_upper_u16(ch: u16) -> u16`, `is_wctype_match(ch: u16, mask: u16) -> bool`.
  - `symbol_registry.rs`: 91 varian baru `SymbolId` + `pub const WAVE_TWO_A_SYMBOLS: [SymbolEntry; 195]` + `SymbolRegistry::wave_two_a()`.

- [ ] **Step 1: Tulis stub & unit test gagal (RED) untuk `X64Context`, `TraceFilter`, `crt_helpers`, dan `WAVE_TWO_A_SYMBOLS`**
  - `unwind::tests`: perbarui seluruh test agar memakai `X64Context` 1232B (Review Focus #1).
  - `trace_filter::tests`: `trace_filter_matches_case_insensitive_with_or_without_dll_suffix` dan `trace_filter_rejects_empty_or_blank_module_list` (Review Focus #2).
  - `crt_helpers::tests`: `parse_u64_base` (desimal, hex `0x`, auto `0`, negatif/tanda, overflow `u64::MAX`), `ldexp_f64` (normal, nol, overflow/underflow), `is_wctype_match` (digit/alpha/space/hex).
  - `symbol_registry::tests`: `symbol_registry_resolves_all_one_hundred_ninety_five_wave_two_a_symbols` (memastikan 195 unik per `(library, name)` dan `advapi32.dll`/`setupapi.dll`/`version.dll` terpisah dari `kernel32.dll`).

- [ ] **Step 2: Run RED verification**
  Run: `cargo test -p windows-runtime -- unwind trace_filter crt_helpers symbol_registry`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `unwind.rs`, `trace_filter.rs`, `crt_helpers.rs`, `symbol_registry.rs`, dan re-export di `lib.rs`**
  - `X64Context` menyimpan seluruh field Windows x64 `CONTEXT` (header P1Home..P6Home, `context_flags`, `mx_csr`, seg regs, `eflags`, `dr0..dr7`, `rax..r15`, `rip`, `xmm0..xmm15`, padding/vector regs) dengan byte total tepat `1232` byte.
  - `parse_u64_base`: bebas `std`, bebas panic, `checked_mul`/`checked_add`, kembalikan `overflow = true` dengan `u64::MAX` saat meluap.
  - `ldexp_f64`: loop scaling bit/pangkat 2 murni `#![no_std]` tanpa `libm` atau `libc` (tangani `exp == 0`, `NaN`/`Inf`, dan subnormal).

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**
  Run: `cargo test -p windows-runtime && cargo +nightly miri test -p windows-runtime && cargo clippy -p windows-runtime --all-targets -- -D warnings`
  Expected: PASS, 0 UB/leak Miri, 0 warning.

- [ ] **Step 5: Commit**
  ```bash
  git add crates/windows-runtime/
  git commit -m "feat(windows-runtime): add 1232B X64Context, TraceFilter, crt_helpers, and 195-symbol Wave 2A registry"
  ```

---

### Task 2: `linux-host` — Syscall Baru & `crash_handler.rs` (Async-Signal-Safe Backtrace)

**Files:**
- Modify: `crates/linux-host/src/syscall.rs`
- Create: `crates/linux-host/src/crash_handler.rs`
- Modify: `crates/linux-host/src/module_loader.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `windows_runtime::VirtualAddress` / `portable_executable::VirtualAddress`, `ModuleLoader`.
- Produces:
  - `syscall.rs`:
    - `sys_rt_sigaction(sig: i32, act: *const SigAction, old_act: *mut SigAction) -> Result<(), Errno>` (`SYS_RT_SIGACTION = 13`, `SA_SIGINFO = 0x04`, `SA_ONSTACK = 0x0800_0000`, `SA_RESTORER = 0x0400_0000`, `SigAction` 32B `#[repr(C)]` + `const` assert).
    - `sys_sigaltstack(ss: *const SigAltStack, old_ss: *mut SigAltStack) -> Result<(), Errno>` (`SYS_SIGALTSTACK = 131`, `SigAltStack` 24B `#[repr(C)]` + `const` assert).
    - `sys_unlinkat(dir_fd: FileDescriptor, path_nul: &[u8], flags: i32) -> Result<(), Errno>` (`SYS_UNLINKAT = 263`).
    - `sys_sched_yield() -> Result<(), Errno>` (`SYS_SCHED_YIELD = 24`).
    - `sys_clock_gettime_realtime_ns() -> Result<i128, Errno>` (`CLOCK_REALTIME = 0`).
  - `crash_handler.rs`:
    - `pub const MAX_CRASH_MODULES: usize = 64;`
    - `pub fn install_crash_handlers() -> Result<(), HostError>;` (alokasi `sigaltstack` 64 KiB via `sys_mmap`, pasang `SIGSEGV=11`, `SIGILL=4`, `SIGFPE=8`, `SIGBUS=7`).
    - `pub fn publish_module_snapshot(base: u64, size: u64, name: &str);` (menulis slot array `AtomicU64`/`AtomicUsize` + buffer nama `[u8; 64]` lock-free!).
    - `pub fn clear_module_snapshots();`
    - `pub fn format_fault_location(rip: u64, out: &mut [u8]) -> usize;` (format `<nama_modul>+0x<RVA>` atau `unknown+0x<RIP>` tanpa alokasi heap dan tanpa lock!).

- [ ] **Step 1: Tulis unit test gagal (RED) untuk syscall baru & `crash_handler`**
  - `crash_handler_formats_known_module_plus_rva_and_unknown_address_lock_free` (Review Focus #3).
  - `crash_handler_install_and_sigaltstack_succeeds`.
  - `syscall_sched_yield_and_realtime_clock_succeed`.

- [ ] **Step 2: Run RED verification**
  Run: `cargo test -p linux-host -- crash_handler syscall`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan syscall di `syscall.rs`, `crash_handler.rs`, dan panggil `publish_module_snapshot` di `module_loader.rs`**
  - Pastikan handler sinyal `extern "C" fn crash_signal_handler(sig: i32, info: *const SigInfoRaw, ucontext: *const UContextRaw)` **100% async-signal-safe**: tidak pernah mengambil `FutexLock`, tidak memanggil allocator heap, hanya menulis byte ASCII ke `FileDescriptor::STANDARD_ERROR` via `sys_write`, lalu `sys_exit_group(128 + sig)`.
  - `UContextRaw` fixed-width x86-64 Linux (`mcontext.gregs` di offset `0x28`, `REG_R8..REG_RIP` tepat sesuai ABI kernel x86-64 `ucontext.h`, diverifikasi terhadap `/usr/include/sys/ucontext.h`).

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**
  Run: `cargo test -p linux-host -- crash_handler syscall && cargo clippy -p linux-host --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**
  ```bash
  git add crates/linux-host/src/syscall.rs crates/linux-host/src/crash_handler.rs crates/linux-host/src/module_loader.rs crates/linux-host/src/lib.rs
  git commit -m "feat(linux-host): add async-signal-safe crash backtrace handler and Wave 2A syscalls"
  ```

---

### Task 3: `linux-host` — 57 Simbol `msvcrt.dll` Baru & Builtin `dxvk_support_api.rs` (`ADVAPI32`, `SETUPAPI`, `VERSION`)

**Files:**
- Modify: `crates/linux-host/src/msvcrt_api.rs`
- Create: `crates/linux-host/src/dxvk_support_api.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `windows_runtime::crt_helpers::*`, `windows_runtime::symbol_registry::WAVE_TWO_A_SYMBOLS`, `syscall::sys_lseek/sys_read/sys_write/sys_fstat_size`, `MmapAllocator`.
- Produces:
  - `msvcrt_api.rs`: seluruh **76 simbol `msvcrt.dll`** (`19` lama + `57` baru) menggunakan `SymbolRegistry::wave_two_a()`, termasuk:
    - `__iob_func` mengembalikan pointer statis ke array 3 `CrtFile` (`stdin`/`stdout`/`stderr`, masing-masing berukuran ABI `48` byte `struct _iobuf` di Windows x64 dengan `_file` terhubung ke `_fileno`).
    - `_get_osfhandle` & `_fdopen` & `_fileno` & `_read` & `_write` & `_lseeki64` & `_filelengthi64`.
    - `memcpy`/`memmove` (tangani overlap!), `memset`, `memcmp`, `memchr`, `strlen`, `strcmp`, `strncmp`, `strncpy`, `strchr`, `strcoll`, `strxfrm`, `wcslen`, `wcscmp`, `wcscoll`, `wcsxfrm`, `towlower`, `towupper`, `iswctype`, `strtoul`, `_strtoui64`.
    - `fputc`, `putc`, `fputs`, `fputwc`, `putwc`, `getc`, `getwc`, `ungetc`, `ungetwc`, `fseek`, `ftell`, `fgetpos`, `fsetpos`, `setvbuf`, `_wfopen_s`, `vfprintf`, `fwprintf`.
    - `___lc_codepage_func` (65001 / UTF-8 atau 1252 / C locale), `___mb_cur_max_func` (1), `__setusermatherr` (no-op), `_amsg_exit` (exit 3), `getenv` (via env Linux), `ldexp`, `localeconv` (pointer statis locale `"C"`), `setlocale` (kembalikan `"C"`), `strerror`, `strftime`, `wcsftime`.
  - `dxvk_support_api.rs`:
    - `pub const BUILTIN_ADVAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0003);`
    - `pub const BUILTIN_SETUPAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0004);`
    - `pub const BUILTIN_VERSION_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0005);`
    - `pub fn resolve_advapi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>;` (6 simbol)
    - `pub fn resolve_setupapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>;` (4 simbol)
    - `pub fn resolve_version_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>;` (3 simbol)
    - `pub fn handler_address(id: SymbolId) -> Option<VirtualAddress>;`
    - `AllocateLocallyUniqueId` (counter `AtomicU64` monotonik non-nol), `RegOpenKeyExA`/`RegQueryValueExA`/`RegQueryValueExW` (`ERROR_FILE_NOT_FOUND = 2` bersih untuk key tak dikenal), `RegCloseKey` (`ERROR_SUCCESS`), `RegNotifyChangeKeyValue` (`ERROR_SUCCESS`), `SetupDiGetClassDevsW` (`INVALID_HANDLE_VALUE`), `SetupDiEnumDeviceInterfaces`/`SetupDiGetDeviceInterfaceDetailW`/`SetupDiOpenDevRegKey` (`0` + `ERROR_NO_MORE_ITEMS`), `GetFileVersionInfoSizeA`/`GetFileVersionInfoA`/`VerQueryValueA` (`0` bersih).

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `msvcrt_api` baru & `dxvk_support_api`**
  - `msvcrt_api_handler_address_covers_all_seventy_six_msvcrt_symbols_uniquely`.
  - `msvcrt_api_memmove_handles_overlapping_buffers_and_strtoul_parses_hex_and_overflow` (Review Focus #4).
  - `msvcrt_api_fseek_ftell_fputc_getc_ungetc_round_trips_real_file`.
  - `dxvk_support_api_covers_all_thirteen_advapi_setupapi_version_symbols_uniquely` (Review Focus #5).
  - `dxvk_support_api_luid_monotonic_and_registry_missing_key_returns_not_found` (Review Focus #5).

- [ ] **Step 2: Run RED verification**
  Run: `cargo test -p linux-host -- msvcrt_api dxvk_support_api`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan 57 handler baru di `msvcrt_api.rs` dan buat `dxvk_support_api.rs`**
  - Untuk `vfprintf`/`fwprintf`: format dasar `%s`, `%S`, `%d`, `%u`, `%x`, `%X`, `%p`, `%lld`, `%llu`, `%%` tanpa menarik `std` (aman bila dipanggil DXVK saat menulis log ke `stderr`).
  - Jaga agar seluruh `msvcrt` file handle tetap menghindari hold `FutexLock` saat syscall I/O blocking (`sys_read`/`sys_write`/`sys_lseek`).

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**
  Run: `cargo test -p linux-host -- msvcrt_api dxvk_support_api && cargo clippy -p linux-host --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**
  ```bash
  git add crates/linux-host/src/msvcrt_api.rs crates/linux-host/src/dxvk_support_api.rs crates/linux-host/src/lib.rs
  git commit -m "feat(linux-host): add 57 Wave 2A msvcrt handlers and builtin ADVAPI32/SETUPAPI/VERSION modules"
  ```

---

### Task 4: `linux-host` — Migrasi `X64Context` 1232B + `RtlUnwindEx`, 20 Handler `KERNEL32` Baru, `TraceFilter`, & Integrasi `image_loader.rs`

**Files:**
- Modify: `crates/linux-host/src/seh_host.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/image_loader.rs`

**Interfaces:**
- Consumes: Task 1 (`X64Context`, `TraceFilter`, `WAVE_TWO_A_SYMBOLS`), Task 2 (`crash_handler::*`, `sys_unlinkat`, `sys_sched_yield`, `sys_clock_gettime_realtime_ns`), Task 3 (`dxvk_support_api::*`, `msvcrt_api::*`).
- Produces:
  - `win64_api.rs`:
    - `RuntimeState` memakai `TraceFilter` (ganti `SymbolTraceMode` di internal atau konversi bersih; pertahankan `trace_named_call(library, name, value)` yang memeriksa `trace_filter.matches(library)`!).
    - `win64_rtl_capture_context`, `win64_rtl_virtual_unwind`, `win64_raise_exception` (naked entry shim!), `win64_rtl_unwind_ex` seluruhnya memakai **`X64Context` (1232B)** (Review Focus #1 & #5).
    - 20 handler `KERNEL32` baru: `DeleteFileW`, `DeviceIoControl` (`ERROR_INVALID_FUNCTION`), `FormatMessageA`, `GetModuleFileNameA`, `GetSystemDirectoryA` (`"C:\\Windows\\System32"`), `GetSystemInfo` (`SYSTEM_INFO` 48B fixed-width + `const` assert), `GetSystemTimeAsFileTime` (konversi Unix epoch → Windows FILETIME `116_444_736_000_000_000` × 100ns), `GetTempFileNameW`, `GetTempPathW` (`"C:\\Windows\\Temp\\"`), `GetTimeZoneInformation` (UTC minimal `TIME_ZONE_INFORMATION` 172B), `IsDBCSLeadByteEx` (`0`), `LocalFree` (delegasi `HeapFree`/`NULL`), `ProcessIdToSessionId` (`1`), `ResumeThread` (`0` / prev suspend count), `SetThreadPriority` (`1`), `SleepConditionVariableCS` (unlock CS → futex wait → relock CS), `SwitchToThread` (`sys_sched_yield`), `TryEnterCriticalSection`, `WaitForSingleObjectEx` (delegasi `WaitForSingleObject`), `WideCharToMultiByte` (UTF-16LE → UTF-8/ASCII).
    - `resolve_kernel32_symbol` memakai `SymbolRegistry::wave_two_a()`.
    - `handler_address` mendelegasikan ke `msvcrt_api::handler_address` dan `dxvk_support_api::handler_address`.
  - `image_loader.rs`:
    - `inspect_executable` memakai `SymbolRegistry::wave_two_a()`.
    - `load_and_run_executable` menerima `TraceFilter` (atau sediakan `load_and_run_executable_filtered`), memasang `crash_handler::install_crash_handlers()`, dan mendaftarkan `advapi32.dll`, `setupapi.dll`, `version.dll` ke `loader.builtins_mut()`.

- [ ] **Step 1: Tulis unit test gagal (RED) di `win64_api.rs`**
  - `win64_api_handler_address_covers_all_one_hundred_ninety_five_wave_two_a_symbols_uniquely`.
  - `win64_api_get_system_info_and_filetime_and_wide_to_multibyte_succeed`.
  - `win64_api_try_enter_critical_section_and_local_free_behave_safely`.

- [ ] **Step 2: Run RED verification**
  Run: `cargo test -p linux-host -- win64_api`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan migrasi `X64Context` 1232B, `RtlUnwindEx`, 20 handler `KERNEL32`, `TraceFilter`, dan registrasi builtin `advapi32`/`setupapi`/`version`**
  - Periksa ulang offset naked asm di `win64_rtl_capture_context` & `win64_raise_exception`: `rax=0x78`, `rcx=0x80`, `rdx=0x88`, `rbx=0x90`, `rsp=0x98`, `rbp=0xA0`, `rsi=0xA8`, `rdi=0xB0`, `r8=0xB8`, ..., `r15=0xF0`, `rip=0xF8`, `eflags=0x44`, `context_flags=0x30` (`CONTEXT_FULL`), plus simpan `xmm0..xmm15` (`movdqu`) ke `0x1A0..0x290`!
  - `win64_rtl_unwind_ex(target_frame, target_ip, exception_record, return_value, original_context, _history_table)`: lakukan loop `RtlVirtualUnwind` hingga `establisher >= target_frame` (batas iterasi aman), isi `rax = return_value`, `rip = target_ip`, lalu pulihkan `rsp`/`rbp`/`rbx`/`rsi`/`rdi`/`r12..r15`/`xmm6..xmm15`/`rip` lewat `#[unsafe(naked)]` trampoline `restore_and_jump_x64_context`!
  - `TryEnterCriticalSection`: tambahkan helper `CriticalSectionLayout::try_enter` di `sync_primitives.rs` (non-blocking atomic CAS).

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**
  Run: `cargo test -p linux-host && cargo clippy -p linux-host --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**
  ```bash
  git add crates/linux-host/
  git commit -m "feat(linux-host): migrate SEH to 1232B X64Context, add RtlUnwindEx, 20 KERNEL32 handlers, and builtin DXVK support DLLs"
  ```

---

### Task 5: CLI `--trace-module`, Fixture PE64 Wave 2A, Verifikasi DXVK `161/38` & `157/43`

**Files:**
- Modify: `crates/executable-runner/src/cli.rs`
- Modify: `crates/executable-runner/src/main.rs`
- Modify: `fixtures/windows-m1/kernel32_m1.def`
- Modify: `fixtures/windows-m1/msvcrt_m1.def`
- Modify: `fixtures/windows-m1/seh_unwind_test.c`
- Create: `fixtures/windows-m1/wave2a_dxvk_prep_test.c`
- Modify: `fixtures/windows-m1/build_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs`

**Interfaces:**
- Consumes: Task 1–4 (`TraceFilter`, `X64Context` 1232B, `RtlUnwindEx`, `crash_handler`, 195 simbol).
- Produces:
  - CLI `win64-runner run [--trace-symbols | --trace-module=<csv>] [--prefix <dir>] <path.exe>`.
  - `seh_unwind_test.exe` tervalidasi dengan **`X64Context` 1232B penuh + `RtlUnwindEx`**.
  - `wave2a_dxvk_prep_test.exe` memverifikasi `KERNEL32` baru, `msvcrt` baru, `ADVAPI32`/`SETUPAPI`/`VERSION`, dan `crash_handler` (melalui fixture kecil opsional atau E2E test trigger `ud2` bila perlu).

- [ ] **Step 1: Perbarui `cli.rs` & `main.rs` untuk `--trace-module=<csv>`**
  - Tolak bila `--trace-symbols` dan `--trace-module` diberikan bersamaan, atau `--trace-module=` kosong (Review Focus #2).

- [ ] **Step 2: Migrasikan `seh_unwind_test.c` ke `X64Context` 1232B + tambahkan uji `RtlUnwindEx`, dan buat `wave2a_dxvk_prep_test.c`**
  - `seh_unwind_test.c`: verifikasi `offset_of(CONTEXT, Rip) == 0xF8` & `Rsp == 0x98`, `RtlVirtualUnwind`, `VEH` + `RaiseException` guest `RIP`, dan `RtlUnwindEx` melompat bersih ke target label dengan nilai `rax == 0x12345678` (Review Focus #1 & #5).
  - `wave2a_dxvk_prep_test.c`: verifikasi `GetSystemInfo`, `GetSystemTimeAsFileTime`, `WideCharToMultiByte`, `TryEnterCriticalSection`, `SwitchToThread`, `DeleteFileW`, `memmove` overlap, `strtoul`, `_strtoui64`, `fseek`/`ftell`/`fputc`/`getc`, `AllocateLocallyUniqueId`, `RegOpenKeyExA` (`ERROR_FILE_NOT_FOUND`), `SetupDiGetClassDevsW` (`INVALID_HANDLE_VALUE`), dan `GetFileVersionInfoSizeA` (`0`).

- [ ] **Step 3: Tambahkan E2E test di `crates/executable-runner/tests/end_to_end.rs`**
  - `wave_two_a_prep_fixture_and_trace_module_filter_succeed` (verifikasi `--trace-module=advapi32` hanya mencetak `[CALL] advapi32.dll!...` dan tidak mencetak `kernel32.dll!`).
  - `wave_two_a_dxvk_inspect_reports_zero_non_graphics_missing` (assert `dxgi.dll` → **`161 ready, 38 missing`**, `d3d11.dll` → **`157 ready, 43 missing`**, dan nol `[MISSING]` di `KERNEL32`/`msvcrt`/`ADVAPI32`/`SETUPAPI`/`VERSION`).
  - `wave_two_a_cli_rejects_invalid_trace_module_combinations`.

- [ ] **Step 4: Bangun fixture dan jalankan seluruh gerbang verifikasi Wave 2A**
  Run:
  ```bash
  bash fixtures/windows-m1/build_fixtures.sh && \
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings && \
  cargo build --release -p executable-runner
  ```
  Expected: seluruh test PASS, Miri 0 UB/leak, Clippy 0 warning, `win64-runner` tetap ELF64 statis murni tanpa `libc`/`libstd`.

- [ ] **Step 5: Commit**
  ```bash
  git add crates/executable-runner/ fixtures/windows-m1/ docs/superpowers/specs/2026-12-29-milestone2-dxvk-wayland-design.md docs/superpowers/plans/2026-12-29-milestone2-wave2a-dxvk-symbols-debug.md
  git commit -m "test(m2-wave2a): add --trace-module CLI, 1232B RtlUnwindEx fixture, wave2a DXVK prep tests, and verify 161/38 & 157/43"
  ```

---

## Kriteria Selesai Wave 2A
- Seluruh 5 task selesai, terverifikasi hijau, dan di-commit rapi di `main`.
- `win64-runner inspect` pada DXVK asli melaporkan `dxgi.dll: 161 ready, 38 missing` dan `d3d11.dll: 157 ready, 43 missing` (nol missing pada `KERNEL32`, `msvcrt`, `ADVAPI32`, `SETUPAPI`, `VERSION`).
- `win64-runner` tetap `#![no_std]` statis murni bebas `libc`/`libstd`, Miri 0 UB/leak, Clippy 0 warning, dan audit statis `AGENTS.md` bersih.
- Siap lanjut menulis plan **Wave 2B** (`ThreadSpawner` + `crates/wayland-runner` + `libwayland-client.so.0` + `USER32`/`GDI32`).
