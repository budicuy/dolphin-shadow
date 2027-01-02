# Rencana Implementasi Arsitektur Inti Kontrak Wine

> **Untuk worker agen:** WAJIB GUNAKAN SUB-SKILL: `superpowers:subagent-driven-development` (direkomendasikan) atau `superpowers:executing-plans` untuk mengeksekusi rencana ini tugas demi tugas. Gunakan sintaks checkbox (`- [ ]`) untuk melacak progres. Sebelum Task 1, siapkan worktree terisolasi `.worktrees/wine-contract-core` pada branch `feat/wine-contract-core` dari `main` (`bc998c1`) menggunakan `superpowers:using-git-worktrees` (biarkan `.worktrees/zzz-dx11-login` utuh sebagai referensi read-only).

**Tujuan:** Membangun ulang 6 kontrak ABI inti bergaya Wine/Windows (Shared `PEB`/`Ldr`/`ProcessParameters`, Builtin PE64 berbasis disk, `PR_SET_SYSCALL_USER_DISPATCH` & NT API, Pohon Proses IPC & `--use-steam-shim`, `ws2_32` kelas Wine, dan `wintrust`/`crypt32`/`catroot` nyata) secara clean-room di `Dolphin-Shadow`.

**Arsitektur:** Seluruh perubahan tetap berada di dalam topologi 5-crate `Dolphin-Shadow` (4 crate inti `#![no_std]` + `wayland-runner` `std`), tanpa daemon `wineserver` dan tetap memakai `/dev/ntsync` langsung serta Wayland-only. Modul baru dipecah ke file-file saudara yang ramping agar setiap file mematuhi batas ukuran `AGENTS.md` §10 (`<= 600` soft / `<= 1000` baris produksi hard).

**Tech Stack:** Rust 2024 (`#![no_std]` + `alloc` + `smallvec` di crate inti, `std` + `dlopen` OpenSSL/Vulkan/Wayland/PipeWire di `wayland-runner`), Linux x86-64 (`/dev/ntsync`, `PR_SET_SYSCALL_USER_DISPATCH`, `eventfd2`, `poll`), `rustc --target x86_64-pc-windows-msvc` + `llvm-dlltool` + `lld-link` (khusus `tools/steam-shim/`), Miri (`cargo +nightly miri test`), `gdb`/`strace`.

**Spesifikasi:** `docs/superpowers/specs/2026-12-30-wine-contract-core-design.md`

---

## Batasan Global

- **Isolasi repo & data uji:** Dilarang memodifikasi `dolphin-proton`, `.worktrees/zzz-dx11-login`, `/mnt/SSD_Data/GAME/HSR/`, maupun `/tmp/hsr_live/user_registry.bin` (SHA-256 wajib tetap `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`).
- **Header & penamaan (`AGENTS.md` §2 & §10):** Setiap file `.rs` diawali baris pertama persis `// Copyright (c) budicuy by dolphin developer 2026`. Dilarang memakai kata `dolphin`/`shadow` (case-insensitive), nama judul game/anti-cheat, maupun label `wave*`/`phase*`/`round*`/`m1..m9` pada nama crate, modul, tipe, fungsi, variabel, binary, atau output CLI di dalam `crates/`.
- **Lint nol-supresi & `#![no_std]` (`AGENTS.md` §3):** Nol `#[allow(...)]`, nol `.unwrap()`/`.expect()`, `// SAFETY:` di atas setiap blok `unsafe`, komentar kernel-doc pada item publik/non-trivial, dan nol `std`/`libc` di 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`).
- **ABI & Miri (`AGENTS.md` §4 & §7):** Semua struct ABI `#[repr(C)]` memakai tipe fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`) dengan `const _: () = assert!(size_of::<T>() == ...)` dan `offset_of!`. `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test`.
- **Batas ukuran file (`AGENTS.md` §10):** Soft `<= 600` baris, hard `<= 1000` baris produksi non-test dan `<= 1200` baris total per file `.rs`.
- **Kebijakan kompatibilitas:** Nol modifikasi/hooking `mhypbase.dll` atau biner game; `--compat-builtin-dos-stub` / `COMPAT_BUILTIN_DOS_STUB=1` wajib default `false` dan terisolasi; aturan skip sistem memakai prefiks `C:\windows\system32\` (nol hardcode nama executable).

## Fokus Tinjauan (Review Focus)

1. **Worker thread membaca `PEB->Ldr` saat main thread melakukan `LoadLibraryW` dinamis:** Node `LDR_DATA_TABLE_ENTRY` (`0x138`B) tidak boleh berpindah alamat saat arena tumbuh, dan worker thread harus selalu melihat `PEB` proses yang sama (`gs:[0x60]`) termasuk modul yang baru dimuat. *(Diuji pada Task 1 & Task 2)*
2. **Integritas alamat `GetProcAddress` terhadap PE disk & `GetModuleHandleExW(FROM_ADDRESS)`:** Pointer yang dikembalikan `GetProcAddress` wajib berada dalam `[DllBase, DllBase + SizeOfImage)`, identik dengan RVA tabel ekspor file di `drive_c/windows/system32/`, dan pada `ntdll!Nt*/Zw*` berisi prolog syscall Win10 22H2 (`4C 8B D1 B8 <ssn> ... 0F 05 C3`), bukan alamat kode host `0x5555...`. *(Diuji pada Task 6 & Task 7)*
3. **Direct `syscall` dari DLL (`0x1_8000_0000+`) atau shellcode `VirtualAlloc`:** Wajib terperangkap oleh `PR_SET_SYSCALL_USER_DISPATCH` (dan `VirtualAlloc` tidak boleh keluar ke `>= 0x5000_0000_0000`), sedangkan syscall host Rust/`libc`/Vulkan di `>= 0x5000_0000_0000` tidak boleh memicu `SIGSYS` rekursif. *(Diuji pada Task 3 & Task 4)*
4. **Thread terblokir pada `ws2_recv` saat `SO_RCVTIMEO` habis atau saat thread lain memanggil `closesocket()`:** Timeout blocking wajib menghasilkan `WSAETIMEDOUT (10060)` (bukan `WSAEWOULDBLOCK = 10035`), dan `closesocket()` lintas thread wajib segera membangunkan `ws2_recv` tanpa menggantung. *(Diuji pada Task 12)*
5. **Kombinasi `--use-steam-shim --block-first-net-req` pada pohon 3 generasi (`steam.exe` → game → helper):** Shim di `C:\windows\system32\` melewati pemblokiran, meneruskan `--block-first-net-req` tepat 1 lompatan ke game anak langsung, dan menghapus env `BLOCK_FIRST_REQ` agar cucu proses tidak terblokir. *(Diuji pada Task 11 & Task 12)*

---

## Peta Struktur File Baru & Dimodifikasi

| File | Aksi | Tanggung Jawab Tunggal |
|---|---|---|
| `crates/linux-host/src/runtime/thread/process_peb.rs` | Create | `ProcessPeb` bersama per proses, `RtlUserProcessParametersFull`, `CurrentDirectory` mutable, blok `Environment` UTF-16LE, `FastPebLock`/`LoaderLock` |
| `crates/linux-host/src/runtime/thread/ldr_list.rs` | Create | `LdrDataTableEntry64` (`0x138`B) + slab/bump-page `LdrListManager` dinamis ber-`FutexLock` (`Load`/`Memory`/`Init` circular lists) |
| `crates/windows-runtime/src/core/pe_synth.rs` | Create | Pembangun byte PE64 murni `#![no_std]` Miri-verified (`.edata`, `.text` Win10 syscall stubs & `.hdisp` indirect jumps, opt-in DOS stub `0x78`) |
| `crates/linux-host/src/win32/export_tables.rs` | Create | Katalog ekspor sumber tunggal (`ntdll`, `kernel32`, `kernelbase`, `ws2_32`, `advapi32`, `wintrust`, `crypt32`, `msvcrt`, `ucrtbase`, + enumerator generik) |
| `crates/linux-host/src/platform/prefix_materializer.rs` | Create | Materialisasi disk `ThinPrefix` (`system32/*.dll` + stamp, `catroot/{guid}/`, `Temp/`, `syswow64/`, 12 alias font UI, lazy dump on-load) |
| `crates/linux-host/src/runtime/guest_va.rs` | Create | Alokator arena VA guest `[0x1_0000_0000, 0x5000_0000_0000)` selaras 64 KiB |
| `crates/linux-host/src/platform/nt_syscall_trap.rs` | Create | `PR_SET_SYSCALL_USER_DISPATCH` per-thread (+ fallback `seccomp-bpf`) & handler `SIGSYS` untuk ~35 SSN Win10 22H2 |
| `crates/windows-runtime/src/core/smbios.rs` | Create | Pembangun tabel biner SMBIOS 3.0 `#![no_std]` Miri-verified dari field DMI + machine-id |
| `crates/linux-host/src/win32/ntdll/{system_info,process_info,registry,file_section}.rs` | Create | Pemecahan bersih NT API (`NQSI`, `NtQIP`+`NtRead/WriteVM`+`RaiseHardError`, NT Registry terpadu, NT File/Section/VirtualMemory) |
| `crates/linux-host/src/ipc/process_registry.rs` | Create | Registri `<ipc_root>/proc/<pid>.meta` lintas-proses + validasi `kill(pid, 0)` |
| `tools/steam-shim/{main.rs,kernel32.def,build.sh}` | Create | Shim PE64 `#![no_std]` clean-room (~2,5 KiB, tanpa signature Wine) |
| `crates/windows-runtime/src/net_crypto/digest.rs` | Create | Implementasi SHA-1 & SHA-256 `#![no_std]` Miri-verified (fallback headless `CryptCATAdminCalcHash*`) |
| `crates/linux-host/src/win32/crypt32/authenticode.rs` | Create | Parser `SpcIndirectDataContent`, Authenticode PE digest, dan manajemen `CRYPT_PROVIDER_DATA` (`WTHelper*`) |
| `crates/wayland-runner/src/backend/net_crypto/authenticode.rs` | Create | Verifier X.509 OpenSSL kebijakan Authenticode permisif (bertimestamp / root Windows non-TLS) |

---

## Milestone A — Lingkungan Proses Terpadu (Pilar 1)

### Task 1: Shared `ProcessPeb` & `RTL_USER_PROCESS_PARAMETERS` Lengkap + Perbaikan `argv[0]` DOS

**Files:**
- Create: `crates/linux-host/src/runtime/thread/process_peb.rs`
- Modify: `crates/linux-host/src/runtime/thread/mod.rs`
- Modify: `crates/linux-host/src/runtime/thread/teb_peb.rs:159-346`
- Modify: `crates/linux-host/src/runtime/thread/context.rs:22-260,560-580`
- Modify: `crates/linux-host/src/runtime/thread/bootstrap.rs:48-75,330-360`
- Modify: `crates/linux-host/src/runtime/state.rs:115-210`
- Modify: `crates/linux-host/src/runtime/image_loader.rs:270-440`
- Modify: `crates/wayland-runner/src/win32/winhttp/transport.rs:690-715`
- Modify: `crates/wayland-runner/src/main.rs:215-245`
- Modify: `crates/executable-runner/src/main.rs:270-315`
- Test: `crates/linux-host/src/runtime/thread/tests_context.rs`

**Interfaces:**
- Consumes: `HostFilesystem::host_path_to_windows_path`, `UnicodeStringLayout` (`crates/linux-host/src/runtime/process_manager.rs`), `ThreadContext::allocate`.
- Produces:
  - `ProcessPeb::allocate(image_base: u64, cpu_count: u32) -> Result<ProcessPeb, HostError>`
  - `ProcessPeb::peb_addr(&self) -> u64`
  - `ProcessPeb::set_image_base(&self, base: u64)`
  - `ProcessPeb::populate_process_parameters(&self, image_path_dos: &str, command_line_dos: &str, current_dir_dos: &str, window_title: &str, env_utf16: &[u16], stdio: [u64; 3])`
  - `ProcessPeb::update_current_directory(&self, new_dir_dos: &str)`
  - `ProcessPeb::image_path_utf16(&self) -> Option<&[u16]>`
  - `ThreadContext::allocate_with_shared_peb(peb_addr: u64, stack_base: u64, stack_limit: u64) -> Result<ThreadContext, HostError>` (`owns_peb = false`)

- [ ] **Step 1: Tulis unit test yang gagal untuk shared PEB lintas thread dan `ProcessParameters`**

Tambahkan di `crates/linux-host/src/runtime/thread/tests_context.rs`:
- `process_peb_shared_across_worker_threads_and_populates_parameters`: buat 1 `ProcessPeb`, panggil `populate_process_parameters("D:\\App.exe", "\"D:\\App.exe\" -arg", "D:\\", "D:\\App.exe", &[b'A' as u16, b'=' as u16, b'1' as u16, 0, 0], [1, 2, 3])`, lalu buat `ThreadContext::allocate_with_shared_peb(peb.peb_addr(), ...)` untuk 2 thread. Assert: `ctx1.peb_addr() == ctx2.peb_addr() == peb.peb_addr()`, `PEB+0x20` non-null, `ProcessParameters.Flags == 1`, `ImagePathName` di `+0x60` berbunyi `"D:\\App.exe"`, `CommandLine` di `+0x70` berbunyi `"\"D:\\App.exe\" -arg"`, `CurrentDirectory.DosPath` di `+0x38` berbunyi `"D:\\"`, `WindowTitle` di `+0xB0` berbunyi `"D:\\App.exe"`, `Environment` di `+0x80` non-null, `SessionId` di `PEB+0x2C0 == 1`, dan `update_current_directory("C:\\windows")` memperbarui buffer `+0x38` tanpa mengubah pointer.
- `process_peb_drop_worker_does_not_unmap_shared_peb`: drop `ctx1` lalu baca ulang `PEB+0x10` lewat `ctx2` (memastikan `owns_peb = false` tidak meng-`munmap` PEB bersama).

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host process_peb_shared_across_worker_threads`
Expected: FAIL karena `ProcessPeb` dan `allocate_with_shared_peb` belum ada.

- [ ] **Step 3: Implementasikan `ProcessPeb`, `RtlUserProcessParametersFull`, dan wiring shared PEB**

1. Di `crates/linux-host/src/runtime/thread/teb_peb.rs`: tambah konstanta offset PEB `PEB_FAST_PEB_LOCK_OFFSET = 0x38`, `PEB_LOADER_LOCK_OFFSET = 0xA0`, `PEB_SESSION_ID_OFFSET = 0x2C0`, dan perluas `RtlUserProcessParametersFull` (`#[repr(C)]`, ukuran `>= 0x400`) dengan compile-time assertions `offset_of!` pada `flags (0x08)`, `std_input (0x20)`, `std_output (0x28)`, `std_error (0x30)`, `current_dir_dos_path (0x38)`, `current_dir_handle (0x48)`, `dll_path (0x50)`, `image_path_name (0x60)`, `command_line (0x70)`, `environment (0x80)`, `window_title (0xB0)`, `desktop_info (0xC0)`, `environment_size (0x3F0)`.
2. Di `crates/linux-host/src/runtime/thread/process_peb.rs`: implementasikan `ProcessPeb` (memetakan 1 halaman PEB 4 KiB + arena parameter/string terpisah via `sys_mmap`, mengisi `FastPebLock`/`LoaderLock` sebagai `RTL_CRITICAL_SECTION` terinisialisasi, `ProcessHeap = 0x0010_0000`, `OSMajorVersion=10`, `OSMinorVersion=0`, `OSBuildNumber=19045`, `OSPlatformId=2`, `SessionId=1`, dan `DesktopInfo = "WinSta0\\Default"`).
3. Di `context.rs` & `bootstrap.rs`: tambahkan `ThreadContext::allocate_with_shared_peb(peb_addr, stack_base, stack_limit)` (`owns_peb = false`); teruskan `peb_addr` dari `RuntimeState` ke `prepare_child_bootstrap`, `spawn_guest_thread`, dan `winhttp/transport.rs` (ganti `ThreadContext::allocate(0, ...)` memakai `linux_host::runtime::active_peb_addr()`).
4. Di `image_loader.rs`: buat `ProcessPeb`, pasang ke `RuntimeState`, isi `populate_process_parameters` dengan path DOS Windows & environment aktif, dan hubungkan `SetCurrentDirectoryW` ke `ProcessPeb::update_current_directory`.
5. Di `wayland-runner/src/main.rs` & `executable-runner/src/main.rs`: ketika menyusun `guest_cmdline_owned` dari `guest_args`, gunakan hasil `host_path_to_windows_path(&exe_abs_str, &drive_map)` sebagai `argv[0]` (bukan `&exe_abs_str` Linux mentah).

- [ ] **Step 4: Jalankan test & verifikasi pass**

Run: `cargo test -p linux-host process_peb_ && cargo test -p wayland-runner cli::tests`
Expected: PASS (semua unit test `ThreadContext` lama juga tetap lulus).

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/runtime/ crates/wayland-runner/src/ crates/executable-runner/src/main.rs
git commit -m "feat(runtime): share single ProcessPeb across threads and populate ProcessParameters with DOS paths"
```

---

### Task 2: `PEB->Ldr` Dinamis (`0x138` Byte) & Introspeksi Modul Builtin Terpadu

**Files:**
- Create: `crates/linux-host/src/runtime/thread/ldr_list.rs`
- Modify: `crates/linux-host/src/runtime/thread/process_peb.rs`
- Modify: `crates/windows-runtime/src/core/module_table.rs:285-380`
- Modify: `crates/linux-host/src/runtime/module_loader/loader.rs:100-460`
- Modify: `crates/linux-host/src/runtime/module_loader/imports.rs:120-380`
- Modify: `crates/linux-host/src/runtime/image_loader.rs:470-550`
- Modify: `crates/linux-host/src/win32/kernel32/module_fls.rs`
- Modify: `crates/linux-host/src/win32/kernel32/ext_path.rs:60-110,750-800`
- Modify: `crates/linux-host/src/win32/kernel32/ext_types.rs:630-660`
- Modify: `crates/linux-host/src/win32/kernel32/file_ops.rs:570-595`
- Modify: `crates/linux-host/src/win32/ntdll/mod.rs:115-135`
- Test: `crates/linux-host/src/runtime/thread/tests_context.rs`, `crates/linux-host/src/runtime/module_loader/tests.rs`

**Interfaces:**
- Consumes: `ProcessPeb` (Task 1), `PebLdrData`, `ListEntry64`, `ModuleLoader`, `BuiltinModuleRegistry`.
- Produces:
  - `LdrDataTableEntry64` (`#[repr(C)]`, ukuran tepat `0x138` byte, `offset_of!` verified untuk `in_load_order_links=0x00`, `in_memory_order_links=0x10`, `in_initialization_order_links=0x20`, `dll_base=0x30`, `entry_point=0x38`, `size_of_image=0x40`, `full_dll_name=0x48`, `base_dll_name=0x58`, `flags=0x68`, `load_count=0x6C`, `tls_index=0x6E`, `hash_links=0x70`, `time_date_stamp=0x80`, `base_name_hash_value=0xF8`)
  - `LdrListManager::append_module(&mut self, base: u64, entry_point: u64, size_of_image: u32, full_path_utf16: &[u16], base_name_utf16: &[u16], include_in_init_order: bool, flags: u32) -> Option<u64>`
  - `LdrListManager::unlink_module(&mut self, base: u64) -> bool`
  - `BuiltinModuleEntry` diperluas dengan `image_size: u32`, `entry_point: u64`, `full_path_utf16: SmallVec<[u16; 128]>`
  - `ModuleLoader::get_module_file_name_w` / `get_module_handle_by_address` / `get_module_info` mencakup `modules` DAN `builtins`

- [ ] **Step 1: Tulis unit test yang gagal untuk `PEB->Ldr` dinamis, stabilitas alamat node, dan introspeksi builtin**

Tambahkan test:
- `ldr_list_preserves_node_addresses_on_dynamic_load_and_excludes_exe_from_init_order`: pasang `main.exe` (`include_in_init_order=false`), `ntdll.dll`, `kernel32.dll`, catat alamat node `ntdll.dll`, lalu tambahkan 40 modul dinamis melewati batas 1 halaman slab (4 KiB); assert: alamat node `ntdll.dll` tidak berubah, `InLoadOrder` memuat 43 modul dimulai `main.exe`, `InInitializationOrder` memuat 42 modul dimulai `ntdll.dll` (tanpa `main.exe`), `unlink_module` melepaskan node tengah sambil menjaga circularity `Flink`/`Blink` utuh. *(Menutup Review Focus #1)*
- `module_loader_introspection_resolves_builtins_for_filename_from_address_and_k32_info`: assert `get_module_file_name_w(ntdll_h)` mengembalikan `C:\windows\system32\ntdll.dll`, `get_module_handle_by_address(ntdll_h + 0x100)` mengembalikan `Some(ntdll_h)`, dan `K32GetModuleInformation` mengembalikan `(base, size_of_image, entry_point)` valid untuk builtin.
- `load_library_ex_datafile_maps_readonly_without_running_dllmain` dan `search_path_w_finds_file_in_system32_and_exe_dir`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host ldr_list_preserves && cargo test -p linux-host module_loader_introspection_resolves_builtins`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `LdrListManager` (`0x138`B slab), introspeksi builtin, `LoadLibraryEx`, dan `SearchPathW`**

1. Di `ldr_list.rs`: implementasikan `LdrDataTableEntry64` (`0x138`B) dan `LdrListManager` memakai chunk halaman `sys_mmap` 16 KiB (masing-masing menampung node + string UTF-16 tanpa pernah merelokasi chunk lama), dilindungi `FutexLock` di `ProcessPeb`.
2. Di `image_loader.rs`: pada startup, isi `PEB->Ldr` **hanya** dengan `main.exe` (`include_in_init_order=false`), `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, dan DLL yang benar-benar di-import secara statis (menggunakan `SizeOfImage` aktual, bukan `0x4000`).
3. Di `module_loader/{loader.rs, imports.rs}`: panggil `append_module` pada setiap `LoadLibrary*` (disk maupun builtin yang belum ada di `Ldr`) dan `unlink_module` saat `FreeLibrary` mencapai refcount 0; perluas `get_module_file_name_w`, `get_module_handle_by_address`, dan `get_module_info` agar mencari `self.modules` lalu `self.builtins`.
4. Di `kernel32/{ext_types.rs, file_ops.rs, module_fls.rs, ext_path.rs}` & `ntdll/mod.rs`: dukung `LOAD_LIBRARY_AS_DATAFILE` / `LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE` / `LOAD_LIBRARY_AS_IMAGE_RESOURCE` (map RO, kembalikan `base | 2`) dan `DONT_RESOLVE_DLL_REFERENCES` di `LoadLibraryExA/W`; implementasikan `SearchPathW` atas exe dir, cwd, `C:\windows\system32`, `C:\windows`, dan `PATH`; pastikan `RtlPcToFileHeader` dan `K32GetModuleFileNameExA/W` memakai lookup terpadu.

- [ ] **Step 4: Jalankan test & Miri `windows-runtime`**

Run: `cargo test -p linux-host ldr_list_ && cargo test -p linux-host module_loader_ && cargo +nightly miri test -p windows-runtime module_table`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/core/module_table.rs crates/linux-host/src/runtime/ crates/linux-host/src/win32/
git commit -m "feat(loader): add dynamic 0x138-byte PEB->Ldr slab, builtin introspection, LoadLibraryEx flags, and SearchPathW"
```

---

## Milestone B — Fondasi Arena VA Guest & `PR_SET_SYSCALL_USER_DISPATCH` (Pilar 3 Bagian 1)

*(Ditempatkan sebelum aktivasi stub `syscall` in-image `ntdll.dll` agar setiap commit antara tetap hijau dan tidak pernah mengeksekusi SSN Windows sebagai syscall mentah Linux.)*

### Task 3: Arena VA Guest `[0x1_0000_0000, 0x5000_0000_0000)` & Preservasian Section RWX Guest

**Files:**
- Create: `crates/linux-host/src/runtime/guest_va.rs`
- Modify: `crates/linux-host/src/runtime/mod.rs`
- Modify: `crates/linux-host/src/win32/kernel32/memory.rs:100-260`
- Modify: `crates/linux-host/src/runtime/module_loader/mod.rs:285-320`
- Modify: `crates/linux-host/src/runtime/module_loader/imports.rs:145-175`
- Test: `crates/linux-host/src/runtime/guest_va.rs`, `crates/linux-host/src/win32/kernel32/tests/core_api.rs`

**Interfaces:**
- Consumes: `sys_mmap`, `VirtualMemoryTracker`.
- Produces:
  - `GUEST_VA_MIN: u64 = 0x0000_0001_0000_0000`
  - `GUEST_VA_MAX: u64 = 0x0000_5000_0000_0000`
  - `mmap_in_guest_arena(hint: Option<u64>, len: NonZeroUsize, prot: i32, align_64k: bool) -> Result<NonNull<u8>, HostError>` (selalu mengembalikan alamat dalam `[GUEST_VA_MIN, GUEST_VA_MAX)` dan selaras 64 KiB bila `align_64k = true`)

- [ ] **Step 1: Tulis unit test yang gagal untuk alokasi arena VA guest & section RWX**

Tambahkan test:
- `guest_va_mmap_stays_strictly_below_5000_0000_0000_and_64k_aligned`: alokasikan 16 region via `mmap_in_guest_arena(None, 4096, PROT_READ|PROT_WRITE, true)` dan via `VirtualAlloc(NULL, 4096, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)`; assert seluruh alamat `>= 0x1_0000_0000 && < 0x5000_0000_0000` dan `addr % 0x1_0000 == 0`. *(Menutup Review Focus #3)*
- `module_loader_preserves_rwx_on_pe_section_with_execute_and_write_flags`: assert section PE guest ber-flag `IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE` tetap mendapatkan `PROT_READ | PROT_WRITE | PROT_EXEC` (tidak dilucuti `PROT_WRITE`).

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host guest_va_mmap_`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `guest_va.rs` dan hubungkan ke `VirtualAlloc` serta `ModuleLoader`**

1. Di `guest_va.rs`: pertahankan cursor atomik (mulai dari `0x0000_0002_0000_0000` untuk `VirtualAlloc`/DLL dinamis, melangkah 64 KiB dengan `MAP_FIXED_NOREPLACE` atau hint-check dalam `[GUEST_VA_MIN, GUEST_VA_MAX)`, wrap-around aman saat penuh).
2. Di `kernel32/memory.rs`: arahkan `VirtualAlloc` (ketika `lpAddress == NULL` atau di luar zona guest) ke `mmap_in_guest_arena(..., align_64k = true)`.
3. Di `module_loader/imports.rs`: bila preferred `ImageBase` di luar `[GUEST_VA_MIN, GUEST_VA_MAX)` atau bentrok, petakan ulang lewat `mmap_in_guest_arena`. Di `module_loader/mod.rs`: pertahankan `PROT_WRITE` pada section PE yang secara eksplisit memiliki `IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE`.

- [ ] **Step 4: Jalankan test**

Run: `cargo test -p linux-host guest_va_ && cargo test -p linux-host memory && cargo test -p linux-host module_loader`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/runtime/ crates/linux-host/src/win32/kernel32/memory.rs
git commit -m "feat(memory): partition guest VA arena below 0x5000_0000_0000 and preserve PE RWX sections"
```

---

### Task 4: `PR_SET_SYSCALL_USER_DISPATCH` Per-Thread, Handler `SIGSYS` (~35 SSN) & `TRAP_TRACE`

**Files:**
- Create: `crates/linux-host/src/platform/nt_syscall_trap.rs`
- Modify: `crates/linux-host/src/platform/mod.rs`
- Modify: `crates/linux-host/src/platform/syscall/proc.rs:250-384`
- Modify: `crates/linux-host/src/platform/crash_handler.rs:320-380`
- Modify: `crates/linux-host/src/runtime/thread/teb_peb.rs:335-346`
- Modify: `crates/linux-host/src/runtime/thread/context.rs`
- Modify: `crates/linux-host/src/runtime/thread/bootstrap.rs`
- Modify: `crates/linux-host/src/runtime/image_loader.rs:275-295`
- Test: `crates/linux-host/src/platform/nt_syscall_trap.rs`

**Interfaces:**
- Consumes: `GUEST_VA_MIN`/`GUEST_VA_MAX` (Task 3), `HostTebPage`, `signal_restorer` (`crash_handler.rs`).
- Produces:
  - `HostTebPage.syscall_dispatch: u8` (`0 = ALLOW`, `1 = BLOCK`)
  - `sys_prctl_syscall_user_dispatch(mode: u64, off: u64, len: u64, selector: *mut u8) -> Result<(), Errno>` (`prctl(59, ...)`)
  - `install_nt_syscall_trap_for_current_thread(selector_ptr: *mut u8) -> Result<(), HostError>` (dipanggil di `main_thread_context.install_gs()` dan setiap thread baru di `bootstrap.rs`; otomatis memilih rentang pengecualian PIE `[0x5000_0000_0000, 0x7FFF_FFFF_F000)` vs statis non-PIE `[0x0, 0x1_0000_0000)`, dengan fallback `seccomp-bpf` untuk kernel `< 5.11`)
  - Tabel dispatch ~35 SSN Win10 22H2 (`0x00`, `0x04`, `0x0D`, `0x0F`, `0x10`, `0x12`, `0x16`, `0x17`, `0x18`, `0x19`, `0x1C`, `0x1D`, `0x1E`, `0x23`, `0x25`, `0x26`, `0x28`, `0x2A`, `0x2C`, `0x32`, `0x33`, `0x34`, `0x36`, `0x37`, `0x3A`, `0x3D`, `0x3F`, `0x43`, `0x4A`, `0x50`, `0x51`, `0x55`, `0x60`, `0xC0`, `0x116`, `0x16B`)

- [ ] **Step 1: Tulis unit test yang gagal untuk SUD trapping pada buffer `VirtualAlloc`/DLL dinamis & `TRAP_TRACE`**

Tambahkan test:
- `nt_syscall_trap_intercepts_direct_syscall_from_guest_va_buffer_and_allows_host_syscalls`: alokasikan halaman RX di arena guest VA (`mmap_in_guest_arena`), tulis stub x64 `mov r10, rcx; mov eax, 0x34; syscall; ret` (`NtDelayExecution` SSN `0x34`, sudah ada di `main`), pasang `install_nt_syscall_trap_for_current_thread`, panggil fungsi stub dengan delay 0, assert: return `STATUS_SUCCESS (0)`, dan `sys_getpid()` host Rust segera sesudahnya berjalan tanpa `SIGSYS` rekursif. *(Menutup Review Focus #3)*
- `nt_syscall_trap_unhandled_ssn_returns_status_not_implemented`: panggil stub dengan SSN `0x1FFF` dan assert return `0xC000_0002` (`STATUS_NOT_IMPLEMENTED`).
- `crash_handler_clears_rflags_tf_on_trap_trace`: verifikasi `TRAP_TRACE` (`si_code == 2`) membersihkan bit `0x100` pada `RFLAGS` di `ucontext`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host nt_syscall_trap_`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `nt_syscall_trap.rs`, wrapper `prctl(59)`, dan `TRAP_TRACE`**

1. Tambah `sys_prctl_syscall_user_dispatch` dan `sys_seccomp_set_filter` pada `platform/syscall/proc.rs`.
2. Tambah field `pub(super) syscall_dispatch: u8` pada `HostTebPage` (`teb_peb.rs`) dan accessor `syscall_dispatch_selector_ptr(&mut self) -> *mut u8` pada `ThreadContext`.
3. Di `nt_syscall_trap.rs`: pasang handler `SIGSYS` (`SA_SIGINFO | SA_ONSTACK | SA_RESTORER`), deteksi alamat kode host `(&sigsys_handler as *const ()).addr()` untuk memilih rentang pengecualian SUD, set selector `0` (`ALLOW`) saat masuk handler dan `1` (`BLOCK`) tepat sebelum kembali, serta salurkan ~35 SSN Win10 22H2 (SSN yang handler-nya sudah ada di `main` langsung dihubungkan; sisanya mengembalikan `STATUS_NOT_IMPLEMENTED` hingga Task 8/9).
4. Di `crash_handler.rs`: tambahkan penanganan `SIGTRAP` dengan `si_code == 2` (`TRAP_TRACE`) untuk membersihkan bit `RFLAGS.TF` (`1 << 8`).
5. Di `image_loader.rs` dan `bootstrap.rs`: aktifkan `install_nt_syscall_trap_for_current_thread` di main thread dan setiap thread guest baru.

- [ ] **Step 4: Jalankan test**

Run: `cargo test -p linux-host nt_syscall_trap_ && cargo test -p linux-host crash_handler`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/platform/ crates/linux-host/src/runtime/
git commit -m "feat(syscall): add per-thread PR_SET_SYSCALL_USER_DISPATCH trap and TRAP_TRACE handler"
```

---

## Milestone C — Builtin PE64 Berbasis Disk & Tata Letak Prefix (Pilar 2)

### Task 5: Pure-Byte PE64 Synthesizer (`pe_synth.rs`), Slot `kernelbase`/`ucrtbase`, & `CompatOptions`

**Files:**
- Create: `crates/windows-runtime/src/core/pe_synth.rs`
- Modify: `crates/windows-runtime/src/core/mod.rs`
- Modify: `crates/windows-runtime/src/core/compat_config.rs:60-95`
- Modify: `crates/windows-runtime/src/symbols/aliases.rs:1-35`
- Modify: `crates/linux-host/src/win32/handles.rs:110-342`
- Modify: `crates/linux-host/src/win32/mod.rs:35-102`
- Modify: `crates/linux-host/src/win32/dwrite/mod.rs:20-55`
- Test: `crates/windows-runtime/src/core/pe_synth.rs` (unit tests Miri), `crates/linux-host/src/win32/handles.rs`

**Interfaces:**
- Consumes: `portable_executable::PortableExecutable::parse`.
- Produces:
  - `PeExportSpec<'a> { name: &'a str, ordinal: Option<u16>, stub_kind: PeStubKind }` (`PeStubKind::IndirectHdisp` | `PeStubKind::Win10Syscall { ssn: u32 }`)
  - `PeSynthConfig { compat_builtin_dos_stub: bool }` (default `false`; saat `true`: `e_lfanew = 0x78` dan 32 byte `"Wine builtin DLL\0..."` di `0x40..0x60`; saat `false`: `e_lfanew = 0x78` dengan DOS stub standar tanpa string Wine)
  - `SynthesizedPe64 { bytes: Vec<u8>, image_size: u32, text_rva: u32, text_span: u32, hdisp_rva: u32, hdisp_span: u32, entries: Vec<SynthesizedExportSlot> }` (`SynthesizedExportSlot { name_index: usize, thunk_rva: u32, hdisp_index: Option<u32> }`)
  - `synthesize_pe64_export_image(dll_name: &str, image_base: u64, specs: &[PeExportSpec<'_>], config: PeSynthConfig) -> Option<SynthesizedPe64>`
  - `BUILTIN_KERNELBASE_HANDLE` (slot `0x41`), `BUILTIN_UCRTBASE_HANDLE` (slot `0x42`), `BUILTIN_SLOT_COUNT = 66`
  - `CompatOptions.compat_builtin_dos_stub: bool` (default `false`)

- [ ] **Step 1: Tulis unit test yang gagal di `pe_synth.rs`, `aliases.rs`, dan `handles.rs`**

Assert pada test `pe_synth_builds_valid_pe64_with_syscall_and_hdisp_stubs`:
- Hasil `synthesize_pe64_export_image("ntdll.dll", 0x1_8000_0000, &specs, PeSynthConfig { compat_builtin_dos_stub: false })` lulus `PortableExecutable::parse(&out.bytes)`.
- `SectionAlignment == 0x1000`, `FileAlignment == 0x1000`, 3 section (`.edata` RO, `.text` RX, `.hdisp` RW→RO).
- Ekspor `Win10Syscall { ssn: 0x36 }` memancarkan persis 24 byte `4C 8B D1 B8 36 00 00 00 F6 04 25 08 03 FE 7F 01 75 03 0F 05 C3 CD 2E C3` (dipad ke 32B).
- Ekspor `IndirectHdisp` memancarkan `FF 25 <disp32>` dengan target tepat `hdisp_rva + idx * 8`, dan seluruh slot `.hdisp` pada byte mentah bernilai `0`.
- Dengan `compat_builtin_dos_stub: false`, rentang `0x40..0x60` TIDAK mengandung `"Wine builtin DLL"`; dengan `true`, `e_lfanew == 0x78` dan `0x40..0x51 == b"Wine builtin DLL\0"`.
- Di `handles.rs`: `ALL_BUILTIN_HANDLES.len() == 66`, termasuk `kernelbase.dll` (`0x41`) dan `ucrtbase.dll` (`0x42`).
- Di `dwrite/mod.rs`: byte `DWRITE_PE_STUB` lulus `PortableExecutable::parse`.

- [ ] **Step 2: Jalankan test & pastikan gagal**

Run: `cargo test -p windows-runtime pe_synth_ && cargo test -p linux-host builtin_handles_are_unique`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `pe_synth.rs`, perbarui `aliases.rs`, `compat_config.rs`, `handles.rs`, `win32/mod.rs`, dan `dwrite/mod.rs`**

1. Tulis `crates/windows-runtime/src/core/pe_synth.rs` (`#![no_std]` + `extern crate alloc`), memastikan tabel `AddressOfNames` terurut leksikografis dan dukungan ordinal eksplisit (termasuk ordinal BSD `ws2_32` seperti `#1..#23`, `#51..#57`, `#111..#116`, `#151`).
2. Di `aliases.rs`: hapus `lowercase_library == "kernelbase.dll"` agar `kernelbase.dll` berdiri sendiri (tetap teruskan `api-ms-win-core-*` ke `kernel32.dll` dan perbarui unit test `aliases`).
3. Di `handles.rs` & `win32/mod.rs`: tambah slot `0x41` (`BUILTIN_KERNELBASE_HANDLE`) dan `0x42` (`BUILTIN_UCRTBASE_HANDLE`), daftarkan `"kernelbase.dll"` (`kernel32::resolve_kernel32_symbol`) dan `"ucrtbase.dll"` (`msvcrt::resolve_msvcrt_symbol`) sebagai `OverrideDisk`.
4. Di `dwrite/mod.rs`: set `SectionAlignment = 0x1000` dan `FileAlignment = 0x200` pada `DWRITE_PE_STUB`.

- [ ] **Step 4: Jalankan test & Miri**

Run: `cargo +nightly miri test -p windows-runtime pe_synth_ && cargo test -p linux-host handles::tests && cargo test -p linux-host dwrite::tests`
Expected: PASS tanpa error Miri.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/ crates/linux-host/src/win32/
git commit -m "feat(pe-synth): add Miri-verified PE64 export synthesizer and explicit kernelbase/ucrtbase builtin handles"
```

---

### Task 6: Katalog Ekspor Sumber Tunggal, Resolusi In-Image `.text` (Guest VA), & Promosi Malas Builtin

**Files:**
- Create: `crates/linux-host/src/win32/export_tables.rs`
- Modify: `crates/linux-host/src/win32/mod.rs`
- Modify: `crates/linux-host/src/win32/pe_export_image.rs`
- Modify: `crates/linux-host/src/runtime/module_loader/loader.rs`
- Modify: `crates/linux-host/src/runtime/module_loader/imports.rs:385-437`
- Test: `crates/linux-host/src/win32/pe_export_image.rs`, `crates/linux-host/src/win32/export_tables.rs`

**Interfaces:**
- Consumes: `synthesize_pe64_export_image` (Task 5), `mmap_in_guest_arena` (Task 3), `install_nt_syscall_trap_for_current_thread` (Task 4), `LdrListManager` (Task 2), `SymbolRegistry::full()`.
- Produces:
  - `export_specs_for_builtin(dll_name: &str, resolver: BuiltinSymbolResolver) -> Vec<(PeExportSpec<'static>, VirtualAddress)>`
  - `map_synthesized_builtin_image(dll_name: &str, resolver: BuiltinSymbolResolver, config: PeSynthConfig) -> Option<MappedBuiltinPe64>` (`MappedBuiltinPe64 { handle: ModuleHandle, image_size: u32, disk_bytes: Vec<u8> }`, selalu dipetakan di arena `[GUEST_VA_MIN, GUEST_VA_MAX)`)
  - `ModuleLoader::ensure_builtin_promoted(&mut self, canonical_name: &str) -> Option<(ModuleHandle, u32)>` (promosi malas builtin non-inti saat pertama di-import/`LoadLibrary*`, mengembalikan handle guest-VA PE64 + `image_size`, memanggil callback disk materializer jika `ThinPrefix` aktif, dan menambahkan ke `PEB->Ldr`)
  - `ModuleLoader::get_proc_address_inner`: untuk builtin ber-citra PE64, mengembalikan **VA stub `.text` di dalam citra** (bukan alamat Rust host mentah)

- [ ] **Step 1: Tulis unit test yang gagal untuk paritas ekspor, in-image VA, dan promosi malas**

Tambahkan test:
- `export_tables_ntdll_contains_all_implemented_nt_zw_rtl_pairs`: assert setiap fungsi `Nt*`/`Zw*`/`Rtl*` yang diimplementasikan di `ntdll` (termasuk `NtClose`, `NtSetInformationThread`, `NtQueryInformationProcess`, `ZwQueryInformationProcess`, `NtOpenKeyEx`, `NtQueryObject`, `RtlGetVersion`) hadir di `export_specs_for_builtin("ntdll.dll", ...)` dan memiliki `PeStubKind::Win10Syscall` untuk semua SSN Win10 22H2.
- `pe_export_image_get_proc_address_returns_in_image_text_va_matching_export_dir`: bangun `kernel32.dll` dan `ntdll.dll` di arena guest VA, assert `addr >= base && addr < base + image_size && base < 0x5000_0000_0000`, assert `addr == base + rva_dari_export_directory`, memanggil thunk `kernel32` (`.hdisp`) mengembalikan hasil fungsi Rust asli, memanggil thunk `ntdll!NtDelayExecution` (dengan SUD aktif dari Task 4) mengembalikan `STATUS_SUCCESS`, dan byte di `GetProcAddress(ntdll, "NtQuerySystemInformation")` diawali `4C 8B D1 B8 36 00 00 00`. *(Menutup Review Focus #2)*
- `module_loader_lazily_promotes_non_core_builtin_on_load_library`: panggil `load_library("shell32.dll")` dan assert handle berada di arena guest VA (bukan `.rodata` `BUILTIN_PE_STUBS`), memiliki `IMAGE_EXPORT_DIRECTORY` valid, dan masuk `PEB->Ldr`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host export_tables_ && cargo test -p linux-host pe_export_image_get_proc_address`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `export_tables.rs`, refaktor `pe_export_image.rs`, dan resolusi in-image di `ModuleLoader`**

1. Di `export_tables.rs`: sediakan daftar lengkap ekspor `ntdll.dll` (47+ simbol berpasangan `Nt*`/`Zw*` + seluruh `Rtl*` + `Ldr*` + `Dbg*` + `__C_specific_handler` dengan SSN Win10 22H2 eksak) dan `ws2_32.dll` (seluruh 35+ BSD dengan nama DAN ordinal), plus enumerator otomatis berbasis `SymbolRegistry::full()` + resolver untuk DLL lainnya.
2. Di `pe_export_image.rs`: alokasikan lewat `mmap_in_guest_arena` (Task 3), gunakan `synthesize_pe64_export_image` (Task 5), isi array `.hdisp[idx] = target_va.as_u64()`, lalu terapkan W^X (`Header + .edata` = `PROT_READ`, `.text` = `PROT_READ | PROT_EXEC`, `.hdisp` = `PROT_READ`). Simpan `disk_bytes` (dengan `.hdisp` nol dan `.text` identik bit-per-bit!).
3. Di `module_loader/imports.rs` & `loader.rs`: ubah `get_proc_address_inner` dan penambalan IAT agar mencari ekspor di citra PE64 builtin yang dipetakan dan mengembalikan `base + thunk_rva`. Saat `LoadLibrary` / impor menyentuh builtin non-inti yang masih memegang slot `.rodata`, panggil `ensure_builtin_promoted` sekali secara malas.

- [ ] **Step 4: Jalankan seluruh test `linux-host` & `wayland-runner`**

Run: `cargo test -p linux-host pe_export_image && cargo test -p linux-host module_loader && cargo test -p wayland-runner`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/win32/ crates/linux-host/src/runtime/module_loader/
git commit -m "feat(pe-export): unify builtin export tables, return guest-VA in-image .text VAs, and add lazy builtin promotion"
```

---

### Task 7: Materialisasi Disk `ThinPrefix` (`system32/`, `catroot/`, 12 Alias Font) & Flag CLI `--compat-builtin-dos-stub`

**Files:**
- Create: `crates/linux-host/src/platform/prefix_materializer.rs`
- Modify: `crates/linux-host/src/platform/mod.rs`
- Modify: `crates/linux-host/src/platform/filesystem.rs:335-395`
- Modify: `crates/linux-host/src/runtime/image_loader.rs:285-375`
- Modify: `crates/wayland-runner/src/cli.rs:10-145`
- Modify: `crates/wayland-runner/src/main.rs:20-210`
- Modify: `crates/executable-runner/src/cli.rs`
- Modify: `crates/executable-runner/src/main.rs:260-320`
- Test: `crates/linux-host/src/platform/prefix_materializer.rs`, `crates/wayland-runner/src/cli.rs`, `crates/executable-runner/tests/e2e_runtime_core.rs`

**Interfaces:**
- Consumes: `HostFilesystem`, `MappedBuiltinPe64::disk_bytes` (Task 6), `PeSynthConfig` (Task 5).
- Produces:
  - `materialize_thin_prefix_layout(fs: &HostFilesystem) -> Result<(), HostError>` (membuat `system32`, `syswow64`, `Temp`, `Fonts`, `catroot/{127d0a1d-4ef2-11d1-8608-00c04fc295ee}`, `AppData/*`, `drive_c/dxvk_cache` tunggal)
  - `sync_windows_ui_font_aliases(fs: &HostFilesystem) -> usize` (12 alias `arial.ttf`..`lucon.ttf` dari Liberation/Noto/DejaVu host)
  - `materialize_builtin_pe_on_disk(fs: &HostFilesystem, dll_name: &str, bytes: &[u8], stamp_key: u64) -> Result<(), HostError>` (tulis atomik via `.tmp.<pid>` + `renameat`, lewati jika stamp cocok; no-op mutlak pada `PrefixMode::FlatLegacy`)
  - CLI `--compat-builtin-dos-stub` / env `COMPAT_BUILTIN_DOS_STUB=1` seragam pada `wayland-runner` dan `executable-runner`

- [ ] **Step 1: Tulis unit test yang gagal untuk materialisasi disk, bit-parity disk vs memori, `FlatLegacy` nol efek samping, dan CLI flag**

Tambahkan test:
- `prefix_materializer_writes_core_dlls_catroot_temp_and_matches_memory_text`: buat `ThinPrefix` di `/tmp/...`, jalankan materialisasi `ntdll.dll` dengan `compat_builtin_dos_stub = false` lalu `true`; assert: `drive_c/windows/system32/ntdll.dll`, `drive_c/windows/system32/catroot/{127d0a1d-4ef2-11d1-8608-00c04fc295ee}/`, dan `drive_c/windows/Temp/` ada di disk; byte section `.text` di disk persis sama dengan byte `.text` di memori; saat flag berubah `false -> true`, stamp berubah dan `ntdll.dll` di disk langsung memiliki `"Wine builtin DLL\0"` di `0x40..0x51` dan `e_lfanew == 0x78`. *(Menutup Review Focus #2)*
- `prefix_materializer_flat_legacy_creates_zero_files`: assert `FlatLegacy` tidak menulis file apa pun.
- `cli_parses_compat_builtin_dos_stub_in_both_runners`: assert `wayland-runner` (termasuk forwarding ke anak) dan `executable-runner` sama-sama mem-parse `--compat-builtin-dos-stub`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host prefix_materializer_ && cargo test -p wayland-runner compat_builtin_dos_stub`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `prefix_materializer.rs` dan integrasikan ke `image_loader.rs` + kedua runner**

1. Di `prefix_materializer.rs`: implementasikan pembuatan direktori standar, 12 symlink alias font UI Windows (non-destruktif, pakai kandidat `/usr/share/fonts/{liberation,truetype/liberation,noto,TTF,truetype/dejavu}/...`), dan penulisan atomik DLL PE64 ke `drive_c/windows/system32/` dengan stamp FNV-1a (memuat versi + `compat_builtin_dos_stub` + ukuran citra).
2. Di `filesystem.rs`: hapus pembuatan duplikat `<prefix>/dxvk_cache` dan delegasikan ke `drive_c/dxvk_cache`.
3. Di `image_loader.rs`: pada `ThinPrefix`, materialisasi 9 DLL inti `linux-host` (`ntdll`, `kernel32`, `kernelbase`, `advapi32`, `ws2_32`, `wintrust`, `crypt32`, `msvcrt`, `ucrtbase`) + `user32`/`gdi32` bila hadir di `extra_builtins`, serta hubungkan hook lazy materializer ke `ModuleLoader` untuk ~54 builtin lainnya.
4. Di `wayland-runner/src/{cli.rs, main.rs}` & `executable-runner/src/{cli.rs, main.rs}`: tambahkan `--compat-builtin-dos-stub`, env `COMPAT_BUILTIN_DOS_STUB=1`, dan perbarui teks `USAGE`.

- [ ] **Step 4: Jalankan seluruh test terkait**

Run: `cargo test -p linux-host prefix_materializer_ && cargo test -p wayland-runner && cargo test -p executable-runner --test e2e_runtime_core`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/ crates/wayland-runner/src/ crates/executable-runner/src/
git commit -m "feat(prefix): materialize disk-backed core system32 PE64 DLLs, catroot, font aliases, and opt-in DOS stub flag"
```

---

## Milestone C (Lanjutan) — Kelengkapan NT API (Pilar 3 Bagian 2)

---

### Task 8: `NtQuerySystemInformation` (`0/1/2/3/11/35/76 RSMB/103/149`), `NtQueryInformationProcess` (`0/7/26/27/30/31/34/36/43`) & Thread Info (`0/9/17`)

**Files:**
- Create: `crates/windows-runtime/src/core/smbios.rs`
- Create: `crates/linux-host/src/win32/ntdll/system_info.rs`
- Create: `crates/linux-host/src/win32/ntdll/process_info.rs`
- Modify: `crates/windows-runtime/src/core/mod.rs`
- Modify: `crates/linux-host/src/runtime/thread/manager.rs`
- Modify: `crates/linux-host/src/runtime/thread/bootstrap.rs`
- Modify: `crates/linux-host/src/win32/ntdll/mod.rs`
- Modify: `crates/linux-host/src/win32/ntdll/zw_stubs.rs`
- Modify: `crates/linux-host/src/platform/nt_syscall_trap.rs`
- Test: `crates/windows-runtime/src/core/smbios.rs`, `crates/linux-host/src/win32/ntdll/system_info.rs`, `crates/linux-host/src/win32/ntdll/process_info.rs`

**Interfaces:**
- Consumes: `ProcessPeb` (Task 1), `ThreadControlBlock`, `nt_syscall_trap` (Task 4).
- Produces:
  - `SmbiosDmiInput<'a>` & `build_smbios_rsmb_table(input: &SmbiosDmiInput<'_>) -> Vec<u8>` (pure `#![no_std]` Miri-verified, struktur `RawSmbiosData` v3.0 + tipe 0/1/2/3/4/32/127, tanpa string `"Wine"`)
  - `ntdll_nt_query_system_information` mendukung class `0, 1, 2, 3, 5, 11, 35, 76 (RSMB Enum+Get), 103, 149`
  - `ntdll_nt_query_information_process` mendukung class `0 (ProcessBasicInformation 48B), 7, 26, 27 (\??\D:\...), 30, 31, 34, 36, 43 (D:\...)`; class tak dikenal mengembalikan `STATUS_INVALID_INFO_CLASS (0xC000_0003)`
  - `ntdll_nt_read_virtual_memory` & `ntdll_nt_write_virtual_memory` (self-process; `STATUS_ACCESS_DENIED` untuk PID remote)
  - `ntdll_nt_query_information_thread(0, 9, 17)` & `ntdll_nt_set_information_thread(17)` berbasis `ThreadControlBlock.dbg_hidden` & `win32_start_address`
  - `ntdll_nt_raise_hard_error` mencatat `[HARDERR]` ke `stderr`

- [ ] **Step 1: Tulis unit test yang gagal untuk SMBIOS RSMB, `NtQIP(0/27/43)`, `NQSI(76/103)`, `NtRead/WriteVM`, dan `ThreadControlBlock` class 0/9/17**

Tambahkan test:
- `smbios_rsmb_table_contains_valid_header_and_no_wine_strings` (Miri di `windows-runtime`): verifikasi header 8B (`major=3`, `length`), tipe 0/1/2/3/127 terterminasi double-NUL, dan tidak ada substring `"Wine"`.
- `ntdll_query_system_info_76_enumerates_and_gets_rsmb_and_supports_classes_0_1_2_3_11_35_103_149`: assert `Action=0` mengembalikan `TableBufferLength == 4` & ID `0`; `Action=1` mengembalikan `STATUS_BUFFER_TOO_SMALL` saat buffer kurang lalu `STATUS_SUCCESS` saat cukup.
- `ntdll_query_info_process_supports_0_27_43_and_returns_invalid_info_class_for_unknown`: assert class `0` menulis `PebBaseAddress == peb_addr`, `UniqueProcessId == pid`, `InheritedFromUniqueProcessId`; class `27` menulis `\??\...`; class `43` menulis `D:\...`; class `999` mengembalikan `0xC000_0003`.
- `ntdll_thread_info_0_9_17_uses_real_tcb_and_validates_handle`: assert class `0` berisi `TebBaseAddress` non-zero, class `9` berisi `win32_start_address`, class `17` menolak `len != 1` (query) & `len != 0` (set) serta menolak handle tidak valid.
- `ntdll_read_write_virtual_memory_succeeds_for_self_and_denies_remote`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p windows-runtime smbios_ && cargo test -p linux-host ntdll_query_info_process_supports`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `smbios.rs`, `system_info.rs`, `process_info.rs`, dan update `ThreadControlBlock` + `ntdll`**

1. Tulis `crates/windows-runtime/src/core/smbios.rs` (SMBIOS 3.0 header + Type 0 BIOS, Type 1 System, Type 2 Baseboard, Type 3 Chassis, Type 4 Processor, Type 32 Boot, Type 127 End).
2. Tulis `crates/linux-host/src/win32/ntdll/system_info.rs`: baca `/sys/class/dmi/id/*` + `/etc/machine-id` (fallback `/var/lib/dbus/machine-id`) sekali dan cache hasilnya untuk class `76`; implementasikan class `0, 1, 2, 3, 5, 11, 35, 103, 149`.
3. Tulis `crates/linux-host/src/win32/ntdll/process_info.rs`: implementasikan `NtQueryInformationProcess` (`0, 7, 26, 27, 30, 31, 34, 36, 43`), `NtReadVirtualMemory` / `NtWriteVirtualMemory` (self-process), `NtRaiseHardError` (`[HARDERR]` UTF-16→UTF-8 ke stderr).
4. Perbarui `ThreadControlBlock` (simpan `dbg_hidden: AtomicBool`, `win32_start_address: u64`, `teb_base: AtomicU64`), hapus array statis `HIDDEN_DEBUGGER_TIDS`, hubungkan semua fungsi `Nt*`/`Zw*` di `ntdll/mod.rs`, `export_tables.rs`, dan `nt_syscall_trap.rs`.

- [ ] **Step 4: Jalankan test & Miri**

Run: `cargo +nightly miri test -p windows-runtime smbios_ && cargo test -p linux-host ntdll_`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/core/ crates/linux-host/src/
git commit -m "feat(ntdll): implement NQSI 0/1/2/3/11/35/76/103/149, NtQIP 0/27/43, self-process NtRead/WriteVM, and TCB thread info"
```

---

### Task 9: NT Registry Terpadu, `NtQueryObject(0/1/2)`, & NT File/Section/VirtualMemory API

**Files:**
- Create: `crates/linux-host/src/win32/ntdll/registry.rs`
- Create: `crates/linux-host/src/win32/ntdll/file_section.rs`
- Modify: `crates/windows-runtime/src/core/handle_table.rs:25-70`
- Modify: `crates/linux-host/src/runtime/state.rs:280-415`
- Modify: `crates/linux-host/src/win32/advapi32/registry_store.rs`
- Modify: `crates/linux-host/src/win32/advapi32/registry_api.rs`
- Modify: `crates/linux-host/src/win32/advapi32/tests_dxvk.rs:205-255`
- Modify: `crates/linux-host/src/win32/ntdll/mod.rs`
- Modify: `crates/linux-host/src/platform/nt_syscall_trap.rs`
- Test: `crates/linux-host/src/win32/ntdll/registry.rs`, `crates/linux-host/src/win32/ntdll/file_section.rs`

**Interfaces:**
- Consumes: `HandleTable`, `advapi32::registry_store`, `HostFilesystem`, `ModuleLoader`.
- Produces:
  - `HandleEntry::RegistryKey(u64)` (tutup lewat `NtClose`, `CloseHandle`, dan `RegCloseKey`)
  - `NtOpenKey` (`0x12`), `NtOpenKeyEx` (`0x116`), `NtCreateKey` (`0x1D`), `NtDeleteKey` (`0xC0`), `NtQueryKey` (`0x16`), `NtEnumerateKey` (`0x32`), `NtQueryValueKey` (`0x17`: `KeyValueBasicInformation=0`, `KeyValueFullInformation=1`, `KeyValuePartialInformation=2`), `NtSetValueKey` (`0x60`) menerjemahkan `\Registry\Machine\...` → `HKLM` dan `\Registry\User\...` → `HKCU`
  - `NtQueryObject` (`0x10`) class `0` (`ObjectBasicInformation`), `1` (`ObjectNameInformation`), `2` (`ObjectTypeInformation`)
  - `NtOpenFile` (`0x33`), `NtCreateFile` (`0x55`), `NtQueryAttributesFile` (`0x3D`), `NtCreateSection` (`0x4A`), `NtOpenSection` (`0x37`), `NtMapViewOfSection` (`0x28`), `NtUnmapViewOfSection` (`0x2A`), `NtQueryVirtualMemory` class `0` & `2` (`MemoryMappedFilenameInformation`)

- [ ] **Step 1: Tulis unit test yang gagal untuk NT Registry, `NtQueryObject(0/1/2)`, dan NT File/Section/VirtualMemory(2)**

Tambahkan test:
- `ntdll_registry_create_set_query_partial_and_nt_close_roundtrip`: buat key `\Registry\Machine\Software\TestKey` lewat `NtCreateKey`, tulis DWORD via `NtSetValueKey`, baca via `NtQueryValueKey(KeyValuePartialInformation=2)` dan `RegQueryValueExW`, tutup via `NtClose` → assert handle tidak lagi valid.
- `ntdll_query_object_supports_basic_name_and_type_classes`: assert class `1` mengembalikan `\Registry\...` untuk key dan `\??\...` untuk file; class `2` mengembalikan `"Key"` / `"File"` / `"Section"`.
- `ntdll_open_file_create_section_map_view_and_query_mapped_filename`: buka file via `NtOpenFile(L"\\??\\C:\\sample.bin")`, buat section via `NtCreateSection`, petakan via `NtMapViewOfSection`, baca byte & verifikasi `NtQueryVirtualMemory(..., class=2)` mengembalikan path `\??\...`, lalu `NtUnmapViewOfSection` + `NtClose`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host ntdll_registry_ && cargo test -p linux-host ntdll_open_file_`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `registry.rs`, `file_section.rs`, `HandleEntry::RegistryKey`, dan `NtQueryObject(1/2)`**

1. Di `windows-runtime/src/core/handle_table.rs` & `linux-host/src/runtime/state.rs`: tambahkan varian `HandleEntry::RegistryKey(u64)` (beserta penyimpanan nama objek opsional atau lookup balik path fd/key untuk `NtQueryObject(1)`).
2. Di `advapi32/registry_store.rs` & `registry_api.rs`: expose helper pembukaan/pembacaan/penulisan berbasis key ID agar `RegOpenKeyExW` dan `NtOpenKey*` berbagi tabel key yang sama serta `RegCloseKey` & `NtClose` saling kompatibel. Perbarui `tests_dxvk.rs` agar memverifikasi perilaku NT Registry nyata.
3. Di `ntdll/registry.rs`: parse `OBJECT_ATTRIBUTES` (termasuk `RootDirectory` + `ObjectName` `UNICODE_STRING`), terjemahkan `\Registry\Machine` / `\Registry\User`, dan format `KEY_VALUE_{BASIC,FULL,PARTIAL}_INFORMATION` serta `KEY_BASIC_INFORMATION`.
4. Di `ntdll/file_section.rs`: implementasikan `NtOpenFile`, `NtCreateFile`, `NtQueryAttributesFile`, `NtCreateSection` (data & `SEC_IMAGE`), `NtOpenSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection`, dan `NtQueryVirtualMemory` class `2` (`MemoryMappedFilenameInformation` atas modul termuat, builtin, dan section file).
5. Hubungkan seluruh SSN ke `nt_syscall_trap.rs` & `export_tables.rs`.

- [ ] **Step 4: Jalankan test & Miri**

Run: `cargo +nightly miri test -p windows-runtime handle_table && cargo test -p linux-host ntdll_ && cargo test -p linux-host advapi32`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/core/handle_table.rs crates/linux-host/src/
git commit -m "feat(ntdll): unify NT Registry with HandleTable and implement NtQueryObject(0/1/2) and NT file/section APIs"
```

---

## Milestone D — Pohon Proses Nyata & Peluncuran Native `--use-steam-shim` (Pilar 4)

### Task 10: Registri Proses Lintas-Proses `<ipc_root>/proc/<pid>.meta`, Remote Query & `Module32`/`Thread32`

**Files:**
- Create: `crates/linux-host/src/ipc/process_registry.rs`
- Modify: `crates/linux-host/src/ipc/mod.rs`
- Modify: `crates/linux-host/src/runtime/image_loader.rs`
- Modify: `crates/linux-host/src/runtime/process_manager.rs`
- Modify: `crates/linux-host/src/win32/ntdll/process_info.rs`
- Modify: `crates/linux-host/src/win32/kernel32/ext_path.rs`
- Modify: `crates/linux-host/src/win32/kernel32/ext_process.rs`
- Modify: `crates/linux-host/src/win32/kernel32/sys_misc.rs:250-300`
- Modify: `crates/wayland-runner/src/backend/process/spawner.rs`
- Test: `crates/linux-host/src/ipc/process_registry.rs`, `crates/linux-host/src/runtime/process_manager.rs`

**Interfaces:**
- Consumes: `ipc::namespace::active_ipc_root`, `NtQueryInformationProcess(0/27/43)` (Task 8), `ModuleLoader` (Task 2), `ThreadManager`.
- Produces:
  - `ProcessMetaRecord { pid: u32, ppid: u32, session_id: u32, creation_time_100ns: u64, windows_image_path: SmallVec<[u8; 260]> }`
  - `register_current_process(ipc_root: &[u8], record: &ProcessMetaRecord) -> Result<(), HostError>` (tulis atomik `<ipc_root>/proc/<pid>.meta`)
  - `unregister_current_process(ipc_root: &[u8], pid: u32)`
  - `list_live_processes(ipc_root: &[u8]) -> Vec<ProcessMetaRecord>` (filter `kill(pid, 0) == 0`)
  - `lookup_live_process(ipc_root: &[u8], pid: u32) -> Option<ProcessMetaRecord>`
  - Env `WIN64_PARENT_PID` diteruskan otomatis oleh `PosixProcessSpawner`
  - `Module32FirstW`/`Module32NextW` & `Thread32First`/`Thread32Next` nyata

- [ ] **Step 1: Tulis unit test yang gagal untuk `<ipc_root>/proc/<pid>.meta`, remote image query, dan `Module32`/`Thread32`**

Tambahkan test:
- `process_registry_writes_lists_live_and_filters_dead_pids`: tulis record PID aktif saat ini (`ppid = 12345`) + record PID mati (`999_999_999`), panggil `list_live_processes`; assert hanya PID aktif muncul dan `lookup_live_process(pid)` mengembalikan `windows_image_path` eksak.
- `process_manager_snapshot_includes_live_parent_from_ipc_registry_without_spoofing`: assert `NtQuerySystemInformation(5)` dan `Process32FirstW` mencantumkan induk nyata dari `<ipc_root>/proc/` dengan `parent_pid == real_ppid`, dan `QueryFullProcessImageNameW` + `NtQueryInformationProcess(27/43)` pada `OpenProcess(real_ppid)` mengembalikan path induk (bukan path proses pemanggil!).
- `toolhelp32_module32_and_thread32_enumerate_loaded_modules_and_live_threads`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host process_registry_ && cargo test -p linux-host toolhelp32_module32`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `process_registry.rs`, `WIN64_PARENT_PID`, remote query, `Module32`/`Thread32`, dan perbaikan `CreateProcessW`**

1. Di `ipc/process_registry.rs`: tulis format kunci-nilai tetap (atau biner tetap ber-magic) ke `<ipc_root>/proc/<pid>.meta` secara atomik via `.tmp` + `renameat`; bersihkan pada drop/exit.
2. Di `image_loader.rs`: baca `real_parent_pid: Option<u32>` di `RunnerOptions` (dari env `WIN64_PARENT_PID`), daftarkan proses saat ini ke `<ipc_root>/proc/<pid>.meta` saat startup dan bersihkan saat keluar.
3. Di `process_manager.rs`, `ntdll/process_info.rs`, `kernel32/{ext_path.rs, sys_misc.rs, ext_process.rs}`: hubungkan `NtQuerySystemInformation(5)`, `Process32First/Next`, `OpenProcess`, `QueryFullProcessImageNameA/W`, `K32GetModuleFileNameExA/W`, `NtQueryInformationProcess(0/27/43)` ke `process_registry`; implementasikan `Module32FirstW`/`Module32NextW` dan `Thread32First`/`Thread32Next`; perbaiki `CreateProcessW` agar menghormati `lpCurrentDirectory`, `STARTF_USESTDHANDLES`, dan `lpEnvironment`.
4. Di `wayland-runner/src/backend/process/spawner.rs`: set env `WIN64_PARENT_PID=<std::process::id()>` pada setiap anak `Command`.

- [ ] **Step 4: Jalankan test**

Run: `cargo test -p linux-host process_ && cargo test -p linux-host toolhelp32_ && cargo test -p executable-runner --test e2e_process_ipc_net`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/ crates/wayland-runner/src/backend/process/spawner.rs
git commit -m "feat(process): add cross-process IPC registry, real parent PID tracking, remote queries, and Module32/Thread32"
```

---

### Task 11: Shim Clean-Room `tools/steam-shim/` & Integrasi `--use-steam-shim` (One-Hop Forwarding)

**Files:**
- Create: `tools/steam-shim/main.rs`
- Create: `tools/steam-shim/kernel32.def`
- Create: `tools/steam-shim/build.sh`
- Modify: `crates/wayland-runner/src/cli.rs`
- Modify: `crates/wayland-runner/src/main.rs`
- Modify: `crates/wayland-runner/src/backend/process/spawner.rs`
- Test: `crates/wayland-runner/src/cli.rs`

**Interfaces:**
- Consumes: `process_registry` & `WIN64_PARENT_PID` (Task 10), `prefix_materializer` (Task 7).
- Produces:
  - Biner PE64 `#![no_std]` `tools/steam-shim/build/steam.exe` (~2,5 KiB, header Windows standar, nol string Wine, nol Steam IPC)
  - Flag CLI/env `wayland-runner`: `--use-steam-shim` / `WIN64_USE_STEAM_SHIM=1` (tidak pernah diteruskan ke anak), `--steam-shim-path=<path>` / `WIN64_STEAM_SHIM_PATH`
  - Kontrak one-hop forwarding `--block-first-net-req` (`spawner::set_one_hop_child_args`): shim meneruskan `--block-first-net-req` tepat satu lompatan ke game anak langsung sambil menghapus env `BLOCK_FIRST_REQ` pada proses anak; proses non-shim tidak pernah meneruskan `--block-first-net-req`
  - Perbaikan `--emulate-parent-process=<nama>`: tidak diteruskan ke anak dan mengembalikan path `C:\windows\system32\<nama>`

- [ ] **Step 1: Tulis unit test yang gagal untuk `--use-steam-shim`, non-forwarding, one-hop `--block-first-net-req`, dan `--emulate-parent-process`**

Tambahkan di `crates/wayland-runner/src/cli.rs`:
- `parse_run_args_use_steam_shim_is_not_forwarded_and_strips_emulate_parent`: assert `parsed.use_steam_shim == true`, `forwarded_flags` tidak memuat `--use-steam-shim` maupun `--emulate-parent-process=...`.
- `build_steam_shim_launch_plan_computes_dos_cmdline_and_one_hop_block_flag`: assert saat `use_steam_shim=true` dan `block_first_net=true`, target awal adalah `<prefix>/drive_c/windows/system32/steam.exe`, `guest_cmdline` berbunyi `"C:\windows\system32\steam.exe" "D:\Game.exe" -force-d3d11`, `one_hop_args` berisi `["--block-first-net-req"]`, dan env `BLOCK_FIRST_REQ` diinstruksikan untuk dihapus bagi cucu. *(Menutup Review Focus #5)*
- Pertahankan test lama `parse_run_args_does_not_forward_block_first_net_req_to_children` tetap lulus pada mode non-shim.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p wayland-runner parse_run_args_use_steam_shim`
Expected: FAIL.

- [ ] **Step 3: Buat `tools/steam-shim/` dan integrasikan `--use-steam-shim` di `wayland-runner`**

1. Tulis `tools/steam-shim/{main.rs, kernel32.def, build.sh}` (clean-room `#![no_std]` PE64: baca `GetCommandLineW()`, lewati `argv[0]`, panggil `CreateProcessW(NULL, tail, ..., inherit=1, ...)` → `WaitForSingleObject(INFINITE)` → `GetExitCodeProcess` → `ExitProcess`, tanpa signature Wine). Jalankan `bash tools/steam-shim/build.sh` untuk memverifikasi build menghasilkan PE64 valid ~2,5 KiB.
2. Di `wayland-runner/src/{cli.rs, main.rs}` & `spawner.rs`:
   - Parse `--use-steam-shim` (`WIN64_USE_STEAM_SHIM=1`) & `--steam-shim-path=<path>` (`WIN64_STEAM_SHIM_PATH`).
   - Saat `--use-steam-shim` aktif: wajibkan `ThinPrefix`, cari shim (`--steam-shim-path` → `<exe_dir>/steam.exe` → `<prefix>/drive_c/windows/system32/steam.exe` → `tools/steam-shim/build/steam.exe`), salin ke `<prefix>/drive_c/windows/system32/steam.exe` bila belum sama, petakan folder game ke `D:`, set initial exe ke shim dengan `guest_cmdline` DOS penuh & cwd ke folder game.
   - Tambah `set_one_hop_child_args` pada `spawner.rs`: ketika shim memanggil `CreateProcessW`, sisipkan `--block-first-net-req` hanya jika diminta pada launch root, dan panggil `cmd.env_remove("BLOCK_FIRST_REQ")` agar cucu proses tidak terpengaruh env.
   - Di `kernel32/{ext_path.rs, sys_misc.rs}`: ubah path fallback `--emulate-parent-process` dari `C:\<nama>` menjadi `C:\windows\system32\<nama>`.

- [ ] **Step 4: Jalankan test & verifikasi build shim**

Run: `bash tools/steam-shim/build.sh && cargo test -p wayland-runner`
Expected: `tools/steam-shim/build/steam.exe` terbangun bersih dan semua test `wayland-runner` PASS.

- [ ] **Step 5: Commit**

```bash
git add tools/steam-shim/main.rs tools/steam-shim/kernel32.def tools/steam-shim/build.sh crates/wayland-runner/src/ crates/linux-host/src/win32/kernel32/
git commit -m "feat(launcher): add clean-room steam.exe shim, --use-steam-shim flow, and one-hop block-first-net-req"
```

---

## Milestone E — `ws2_32` Kelas Wine & `wintrust`/`crypt32` Nyata (Pilar 5 & 6)

### Task 12: `ws2_32.dll` Nama+Ordinal, Blocking Poll Timeout (`WSAETIMEDOUT`), `closesocket` Wakeup & DNS Multi-IP

**Files:**
- Modify: `crates/linux-host/src/win32/ws2_32/mod.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/socket.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/events.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/reactor.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/dns.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/tests.rs`
- Modify: `crates/linux-host/src/win32/export_tables.rs`

**Interfaces:**
- Consumes: `ProcessPeb::image_path_utf16` (Task 1), `sys_poll`, `sys_eventfd2`, `sys_clock_gettime_monotonic_ns`.
- Produces:
  - `resolve_ws2_32_symbol`: resolusi ganda `SymbolLookup::Name` DAN `SymbolLookup::Ordinal` untuk seluruh 35+ fungsi BSD (`socket`, `connect`, `send`, `sendto`, `recv`, `recvfrom`, `setsockopt`, `getsockopt`, `ioctlsocket`, `select`, `closesocket`, `shutdown`, `WSAStartup`, `WSACleanup`, `WSAGetLastError`, `WSASetLastError`, `bind`, `listen`, `accept`, `getpeername`, `getsockname`, `htonl`, `htons`, `ntohl`, `ntohs`, `inet_addr`, `inet_ntoa`, `gethostname`, `getprotobyname`, `gethostbyaddr`, `gethostbyname`, `getservbyname`, `getservbyport`, `__WSAFDIsSet`, `WSAConnect`)
  - `is_system32_process() -> bool` (helper AG1-compliant mengecek prefiks `C:\windows\system32\` pada `PEB->ProcessParameters->ImagePathName`, dipakai bersama oleh `ws2_32` & `wintrust`)
  - Per-socket `SocketMeta { nonblocking: bool, rcvtimeo_ms: u32, sndtimeo_ms: u32, closed: Arc<AtomicBool>, cancel_fd: FileDescriptor }`

- [ ] **Step 1: Tulis unit test yang gagal untuk seluruh 5 kontrak baru `ws2_32`**

Tambahkan di `crates/linux-host/src/win32/ws2_32/tests.rs`:
- `ws2_32_resolves_all_35_bsd_symbols_by_both_name_and_ordinal`: assert setiap nama BSD (`"setsockopt"`, `"ioctlsocket"`, `"recv"`, `"connect"`, `"send"`, `"closesocket"`, `"WSAConnect"`, dll.) menghasilkan alamat identik dengan ordinalnya.
- `ws2_32_blocking_recv_timeout_returns_wsaetimedout_and_getsockopt_roundtrips`: buat pasangan socket TCP loopback, set `SO_RCVTIMEO = 80` ms via `setsockopt`, verifikasi `getsockopt(SO_RCVTIMEO)` mengembalikan tepat `80u32`, panggil `recv` saat peer diam → assert return `SOCKET_ERROR` dan `WSAGetLastError() == 10060` (`WSAETIMEDOUT`, BUKAN `10035`). *(Menutup Review Focus #4)*
- `ws2_32_closesocket_wakes_blocked_recv_on_another_thread`: thread A memanggil blocking `recv` tanpa timeout, setelah 40 ms thread B memanggil `closesocket(s)` → assert thread A kembali dalam `< 500 ms` dengan `SOCKET_ERROR`. *(Menutup Review Focus #4)*
- `ws2_32_translates_msg_waitall_ipv6_v6only_overlapped_multi_wsabuf_and_multi_ip_dns`: assert `MSG_WAITALL (0x8)` diterjemahkan ke `0x100`, `IPV6_V6ONLY (27)` dipetakan ke Linux `26`, `WSASend` dengan 2 `WSABUF` mengirim seluruh byte dari kedua buffer, dan `getaddrinfo` mengembalikan seluruh rantai `ai_next` saat resolver mengembalikan 3 alamat.
- `ws2_32_block_first_req_skips_system32_process`: set `ProcessParameters->ImagePathName` ke `C:\windows\system32\helper.exe` dan assert `BLOCK_FIRST_REQ=1` tidak memblokir `connect()`. *(Menutup Review Focus #5)*

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p linux-host ws2_32_`
Expected: FAIL.

- [ ] **Step 3: Implementasikan peningkatan `ws2_32`**

1. Di `ws2_32/mod.rs`: tambahkan cabang `SymbolLookup::Name` untuk semua 35+ simbol BSD + `WSAConnect`; perluas `SocketMeta` dengan `nonblocking`, `rcvtimeo_ms`, `sndtimeo_ms`, `closed: Arc<AtomicBool>`, `cancel_fd: FileDescriptor`; perluas `map_sockopt_to_linux` untuk `SOL_SOCKET` (`SO_LINGER`, `SO_DONTLINGER`), `IPPROTO_TCP`, `IPPROTO_IP`, `IPPROTO_IPV6` (`IPV6_V6ONLY: 27 -> 26`); tambah helper `translate_win_msg_flags` (`0x8 -> 0x100`) & `is_system32_process()`.
2. Di `ws2_32/socket.rs`: buat socket dengan `SOCK_NONBLOCK | SOCK_CLOEXEC` + `eventfd2`; tulis helper `wait_socket_ready(fd, cancel_fd, events, timeout_ms)` memakai `sys_poll` + monotonic clock sehingga timeout mengembalikan `WSAETIMEDOUT (10060)` dan `closesocket()` men-signal `cancel_fd` + `shutdown(SHUT_RDWR)`; simpan/baca `SO_RCVTIMEO`/`SO_SNDTIMEO` langsung di `SocketMeta` pada `setsockopt` & `getsockopt`; tambahkan `trace_named_call`.
3. Di `ws2_32/reactor.rs`: perluas `PendingSocketOp` dan `wsa_send_common`/`wsa_recv_common` untuk mendukung `count > 1` `WSABUF` (scatter/gather `iovec` atau iterasi berurutan aman).
4. Di `ws2_32/dns.rs`: hormati `hints` (`ai_family`, `ai_socktype`, `ai_protocol`) dan bangun linked list penuh `ai_next` untuk seluruh record hasil `GLIBC_DNS_RESOLVER`.

- [ ] **Step 4: Jalankan seluruh test `ws2_32` & E2E jaringan**

Run: `cargo test -p linux-host ws2_32 && cargo test -p executable-runner --test e2e_process_ipc_net`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/win32/ws2_32/ crates/linux-host/src/win32/export_tables.rs
git commit -m "feat(ws2_32): add dual name/ordinal exports, poll-backed WSAETIMEDOUT, closesocket wakeup, and multi-IP DNS"
```

---

### Task 13: SHA-1/SHA-256 `#![no_std]`, `CryptCATAdmin*` + `WinVerifyTrust` / `WTHelper*` Nyata (1A) & SCM ANSI

**Files:**
- Create: `crates/windows-runtime/src/net_crypto/digest.rs`
- Create: `crates/linux-host/src/win32/crypt32/authenticode.rs`
- Create: `crates/wayland-runner/src/backend/net_crypto/authenticode.rs`
- Modify: `crates/windows-runtime/src/net_crypto/mod.rs`
- Modify: `crates/linux-host/src/win32/crypt32/mod.rs`
- Modify: `crates/linux-host/src/win32/crypt32/wintrust.rs`
- Modify: `crates/linux-host/src/win32/crypt32/tests.rs`
- Modify: `crates/wayland-runner/src/backend/net_crypto/mod.rs`
- Modify: `crates/wayland-runner/src/backend/net_crypto/hooks.rs`
- Modify: `crates/linux-host/src/win32/advapi32/scm.rs`
- Modify: `crates/linux-host/src/win32/advapi32/mod.rs`
- Modify: `crates/linux-host/src/win32/advapi32/tests_scm.rs`

**Interfaces:**
- Consumes: `HostFilesystem`, `CryptoProvider`, `CryptoVerifier`, `is_system32_process` (Task 12), `PortableExecutable::parse`.
- Produces:
  - `windows_runtime::net_crypto::digest::{sha1_digest, sha256_digest, compute_pe_authenticode_digest}` (`#![no_std]`, Miri-verified)
  - `CryptoVerifier::verify_authenticode_chain(&self, cert_ders: &[&[u8]]) -> Result<bool, u32>` (default trait method / ekstensi untuk kebijakan Authenticode permisif 1A di `wayland-runner`)
  - `wintrust.dll`: `CryptCATAdminAcquireContext[2]`, `CryptCATAdminCalcHashFromFileHandle[2]`, `CryptCATAdminEnumCatalogFromHash`, `CryptCATCatalogInfoFromContext`, `CryptCATAdminReleaseCatalogContext`, `CryptCATAdminReleaseContext`, `WinVerifyTrust[Ex]`, `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain`, `WTHelperGetProvCertFromChain`
  - `advapi32.dll`: `OpenSCManagerA`, `CreateServiceA`, `OpenServiceA`, `StartServiceA`, `ChangeServiceConfigA`, `QueryServiceConfigW`

- [ ] **Step 1: Tulis unit test yang gagal untuk SHA-1/SHA-256, `CryptCATAdmin*` (dengan `STUB_WINTRUST=0` & `=1`), `WinVerifyTrust`/`WTHelper*`, dan SCM ANSI**

Tambahkan test:
- `digest_sha1_and_sha256_match_rfc_vectors_and_pe_authenticode_skips_checksum_and_security_dir` (Miri di `windows-runtime`): uji vektor standar `""` dan `"abc"`, serta pastikan mengubah `OptionalHeader.CheckSum` dan `DataDirectory[SECURITY]` tidak mengubah hasil `compute_pe_authenticode_digest`, sedangkan mengubah 1 byte di `.text` mengubah digest.
- `wintrust_acquire_context_creates_catroot_and_calc_hash_works_when_stub_disabled`: set `STUB_WINTRUST = false`, panggil `CryptCATAdminAcquireContext` → assert `TRUE` dan folder `drive_c/windows/system32/catroot/{127d0a1d-4ef2-11d1-8608-00c04fc295ee}` tercipta; panggil `CryptCATAdminCalcHashFromFileHandle` 2 tahap (`NULL` → `20`, lalu buffer 20B) → assert hasil cocok `compute_pe_authenticode_digest`; panggil `CryptCATAdminEnumCatalogFromHash` pada catroot kosong → assert `0` + `ERROR_NOT_FOUND (1168)`.
- `wintrust_win_verify_trust_populates_wthelper_state_and_rejects_unsigned_or_bad_digest`: uji PE tak bertanda tangan (`TRUST_E_NOSIGNATURE`), PE dengan digest `SpcIndirectDataContent` tak cocok (`TRUST_E_BAD_DIGEST`), dan PE bertanda tangan valid dengan `WTD_STATEACTION_VERIFY` → assert `WTHelperProvDataFromStateData` & `WTHelperGetProvSignerFromChain` non-null lalu bebas setelah `WTD_STATEACTION_CLOSE` (diuji baik saat `STUB_WINTRUST=0` maupun `=1`).
- `scm_ansi_wrappers_and_query_service_config_w_roundtrip`: uji `OpenSCManagerA` → `CreateServiceA` → `StartServiceA` → `QueryServiceConfigW`.

- [ ] **Step 2: Jalankan test untuk memastikan gagal**

Run: `cargo test -p windows-runtime digest_ && cargo test -p linux-host wintrust_ && cargo test -p linux-host scm_ansi_`
Expected: FAIL.

- [ ] **Step 3: Implementasikan `digest.rs`, `authenticode.rs` (`linux-host` & `wayland-runner`), `wintrust.rs`, dan SCM ANSI**

1. Di `windows-runtime/src/net_crypto/digest.rs`: implementasikan SHA-1 (FIPS 180-4) dan SHA-256 `#![no_std]` ringkas + `compute_pe_authenticode_digest` (skip `OptionalHeader.CheckSum` dan `DataDirectory[4]`, hash section sesuai urutan `PointerToRawData` + ekor non-sertifikat, fallback raw file hash untuk non-PE).
2. Di `linux-host/src/win32/crypt32/authenticode.rs`: parse `SpcIndirectDataContent` dari PKCS#7 PE (`IMAGE_DIRECTORY_ENTRY_SECURITY`) untuk mengekstrak algoritma + digest yang diklaim dan rantai DER sertifikat; kelola state `CRYPT_PROVIDER_DATA` (berisi array `CRYPT_PROVIDER_SGNR` + `CRYPT_PROVIDER_CERT` fixed-width) terindeks `hWVTStateData`.
3. Di `wayland-runner/src/backend/net_crypto/authenticode.rs` & `hooks.rs`: implementasikan verifikasi rantai X.509 permisif (`X509_V_FLAG_NO_CHECK_TIME` + verifikasi tanda tangan kriptografi antar-sertifikat tanpa menolak root Windows Authenticode non-TLS).
4. Di `linux-host/src/win32/crypt32/wintrust.rs`: implementasikan `CryptCATAdminAcquireContext[2]`, `CalcHashFromFileHandle[2]` (pakai `CryptoProvider` atau fallback `digest.rs`), `EnumCatalogFromHash` (scan `*.cat` bila `STUB_WINTRUST=0`; stub opt-in bila `STUB_WINTRUST=1` & `!is_system32_process()`), `WinVerifyTrust[Ex]` (`WTD_CHOICE_FILE` & `WTD_CHOICE_CATALOG`), dan `WTHelper*`.
5. Di `linux-host/src/win32/advapi32/{scm.rs, mod.rs}`: tambah 5 wrapper ANSI (`OpenSCManagerA`, `CreateServiceA`, `OpenServiceA`, `StartServiceA`, `ChangeServiceConfigA`) + `QueryServiceConfigW`.

- [ ] **Step 4: Jalankan test & Miri**

Run: `cargo +nightly miri test -p windows-runtime digest_ && cargo test -p linux-host crypt32 && cargo test -p linux-host advapi32 && cargo test -p wayland-runner`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/net_crypto/ crates/linux-host/src/win32/ crates/wayland-runner/src/backend/net_crypto/
git commit -m "feat(wintrust): implement real CryptCATAdmin, Authenticode WinVerifyTrust/WTHelper, no_std SHA fallback, and ANSI SCM"
```

---

## Milestone F — Verifikasi Penuh & Eksperimen Terkontrol ZZZ v3.4.0

### Task 14: Gerbang Kualitas Penuh (Miri, Clippy, Workspace Test, Audit `AGENTS.md`)

**Files:**
- Verify only (perbaiki bila ada pelanggaran lint/Miri/ukuran file yang ditemukan)

**Interfaces:**
- Consumes: Seluruh deliverable Task 1–13.
- Produces: Laporan lulus 100% seluruh gerbang kualitas `AGENTS.md`.

- [ ] **Step 1: Jalankan Miri pada `portable-executable` dan `windows-runtime`**

Run: `cargo +nightly miri test -p portable-executable -p windows-runtime`
Expected: 0 error, 0 UB, 0 kebocoran memori.

- [ ] **Step 2: Jalankan Clippy & seluruh test workspace**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
Expected: 0 warnings, semua unit test & E2E test PASS.

- [ ] **Step 3: Audit aturan `AGENTS.md` (§2, §3, §10)**

Run:
```bash
# Cek batas ukuran file (<= 1000 prod / <= 1200 total)
find crates -name '*.rs' -exec wc -l {} + | sort -rn | head -n 20
# Cek nol #[allow], nol .unwrap()/.expect(), nol header copyright terlewat
grep -rnE '#!\[allow|#\[allow|\.unwrap\(|\.expect\(' crates/ || true
grep -rL '^// Copyright (c) budicuy by dolphin developer 2026$' crates/ tools/steam-shim/main.rs || true
# Cek nol kata dolphin/shadow di luar baris 1 dan nol nama game/anti-cheat di crates/
grep -rniE 'dolphin|shadow|zenless|hoyoprotect|mhypbase|starrail' crates/ | grep -v ':1:// Copyright' || true
```
Expected: nol pelanggaran (pecah file ke sub-modul bila ada yang melampaui batas §10).

- [ ] **Step 4: Commit perbaikan audit bila ada**

```bash
git status -sb
```
Expected: working tree bersih dan seluruh commit terverifikasi.

---

### Task 15: Eksperimen Terkontrol ZZZ v3.4.0 (`-force-d3d11`) & Cek Integritas HSR

**Files:**
- Verify only (prefix sementara `/tmp/zzz_wine_core_test_off` dan `/tmp/zzz_wine_core_test_on`; nol modifikasi pada game/HSR/`dolphin-proton`)

**Interfaces:**
- Consumes: `target/release/win64-wayland-runner`, `tools/steam-shim/build/steam.exe`, `/mnt/SSD_Data/GAME/ZZZ/ZenlessZoneZero.exe`.
- Produces: Bukti empiris perbandingan `COMPAT_BUILTIN_DOS_STUB=0` vs `=1` + verifikasi bebas hang `ws2_recv` + verifikasi integritas HSR & `dolphin-proton`.

- [ ] **Step 1: Build release binary dan `steam.exe` shim**

Run: `bash tools/steam-shim/build.sh && cargo build --release -p wayland-runner`
Expected: `tools/steam-shim/build/steam.exe` dan `target/release/win64-wayland-runner` terbangun tanpa warning.

- [ ] **Step 2: Jalankan Uji A (`COMPAT_BUILTIN_DOS_STUB=0`, header PE Windows murni)**

Run (di prefix bersih `/tmp/zzz_wine_core_test_off`, siapkan DXVK `d3d11.dll` + `dxgi.dll` ke `drive_c/windows/system32/`):
```bash
rm -rf /tmp/zzz_wine_core_test_off && mkdir -p /tmp/zzz_wine_core_test_off/drive_c/windows/system32
cp /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/dist/dolphin-proton-0.3.0/files/lib/dxvk/x86_64-windows/{d3d11.dll,dxgi.dll} /tmp/zzz_wine_core_test_off/drive_c/windows/system32/
timeout 60 strace -f -e trace=openat,prctl,rt_sigaction -o /tmp/ds_zzz_off.strace \
  ./target/release/win64-wayland-runner run \
    --prefix=/tmp/zzz_wine_core_test_off \
    --use-steam-shim \
    --trace-loader \
    --trace-module=ws2_32 \
    -- /mnt/SSD_Data/GAME/ZZZ/ZenlessZoneZero.exe -force-d3d11 \
  2>&1 | tee /tmp/ds_zzz_off.log
```
Amati: apakah `mhypbase.dll` membuka `ntdll.dll`/`steam.exe`/`catroot`, apakah `[NT-SYSCALL-MISS]` atau `[SCM] CreateServiceW("HoYoProtect")` muncul, dan apakah `ws2_recv` bebas hang pada `104.18.13.147:443`.

- [ ] **Step 3: Jalankan Uji B (`COMPAT_BUILTIN_DOS_STUB=1`, eksperimen opt-in)**

Run (di prefix bersih `/tmp/zzz_wine_core_test_on`):
```bash
rm -rf /tmp/zzz_wine_core_test_on && mkdir -p /tmp/zzz_wine_core_test_on/drive_c/windows/system32
cp /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton/dist/dolphin-proton-0.3.0/files/lib/dxvk/x86_64-windows/{d3d11.dll,dxgi.dll} /tmp/zzz_wine_core_test_on/drive_c/windows/system32/
timeout 60 strace -f -e trace=openat,prctl,rt_sigaction -o /tmp/ds_zzz_on.strace \
  ./target/release/win64-wayland-runner run \
    --prefix=/tmp/zzz_wine_core_test_on \
    --use-steam-shim \
    --compat-builtin-dos-stub \
    --trace-loader \
    --trace-module=ws2_32 \
    -- /mnt/SSD_Data/GAME/ZZZ/ZenlessZoneZero.exe -force-d3d11 \
  2>&1 | tee /tmp/ds_zzz_on.log
```
Bandingkan log Uji A vs Uji B secara objektif (jika terjadi crash, gunakan `gdb` / `llvm-symbolizer` sesuai `AGENTS.md` §9, bukan tebakan).

- [ ] **Step 4: Verifikasi integritas aset yang tidak boleh disentuh**

Run:
```bash
sha256sum /tmp/hsr_live/user_registry.bin
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton status -sb
git -C /home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/.worktrees/zzz-dx11-login status -sb
```
Expected:
- SHA-256 `/tmp/hsr_live/user_registry.bin` persis `3a197845cb02f6621f2f9ce8b0e2f41c6edc900077f809dff2645a568f3b15a8`.
- `dolphin-proton` bersih (tidak tersentuh).
- `.worktrees/zzz-dx11-login` tidak berubah.
