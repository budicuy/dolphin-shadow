<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Milestone 4 Wave 4B — Frame-Based x64 SEH/C++ Unwind, Virtual SCM (`ServiceTable`), `DeviceNamespace`, & Verifikasi `HoYoKProtect.sys` / `StarRail.exe` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menuntaskan dispatch exception C++/SEH x64 berbasis `.pdata` (`RaiseException` → `RtlVirtualUnwind` → `RtlUnwindEx`) beserta 3 stub blocker Wave 4A (`GetFileInformationByHandleEx`, `GetLocaleInfoEx`, `K32GetModuleInformation`), membangun Virtual SCM (`ServiceTable`) + `DeviceNamespace` `#![no_std]` Miri-verified dengan mode generik `--driver-mode=safe|host`, lalu menguji boot live `StarRail.exe` hingga menembus `[UNHANDLED] exception 0xE06D7363` menuju DX11 Wayland dan memverifikasi penanganan `mhypbase.dll` / `HoYoKProtect.sys` (termasuk batas tegas 1A).

**Architecture:** State machine Virtual SCM (`ServiceTable`), router perangkat virtual (`DeviceNamespace`), `DriverMode`, `HandleEntry::VirtualDevice`, serta parser handler `.pdata` (`parse_unwind_handler` & `DispatcherContext`) diletakkan murni `#![no_std]` dan Miri-verified di `windows-runtime`. Eksekusi frame-based SEH/C++ unwind, 11 API SCM `advapi32.dll`, hook `CreateFileA/W("\\.\*")` + `DeviceIoControl`, dan promosi 3 API `kernel32.dll` diletakkan di `linux-host` (`#![no_std]`, nol `libc`), sementara kedua runner (`win64-runner` & `win64-wayland-runner`) hanya meneruskan opsi CLI/env `--driver-mode=safe|host`.

**Tech Stack:** Rust 2024 (`#![no_std]` 4 crate inti + `std`/`dlopen` khusus `wayland-runner`), DXVK v3.2.1 (`/home/budicuy/Faugus/stella-sora/drive_c/windows/system32/{dxgi.dll,d3d11.dll}`), clang/lld-link freestanding PE64 fixtures, Miri nightly, Clippy `-D warnings`.

**Spec:** [2026-12-29-milestone4-starrail-playable-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-29-milestone4-starrail-playable-design.md)  
**Wave 4A Report:** [2026-12-29-milestone4-wave4a-report.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/reports/2026-12-29-milestone4-wave4a-report.md)

## Global Constraints

- **Isolasi repo:** Dilarang memodifikasi atau menyalin kode dari `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`. Jangan pernah meng-commit biner berhak cipta (`StarRail.exe`, `UnityPlayer.dll`, `GameAssembly.dll`, `mhypbase.dll`, `HoYoKProtect.sys`, `dxgi.dll`, `d3d11.dll`).
- **Penamaan & copyright:** Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, biner, `Cargo.toml`, komentar, atau output CLI (kecuali nama folder root dan baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` pada setiap berkas `.rs`).
- **Kualitas & keamanan Rust:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`/`.expect()` di 4 crate inti, `dead_code = "deny"`, komentar bergaya Linux kernel-doc pada API publik dan `// SAFETY:` di atas setiap blok `unsafe`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):** Newtype `#[repr(transparent)]` (`ServiceManagerHandle`, `ServiceHandle`, `DeviceId`), struct ABI `#[repr(C)]` fixed-width + compile-time `size_of`/`offset_of!` asserts, enum pengganti multi-`bool` (`DriverMode`, `ServiceState`, `UnwindHandlerKind`), `TryFrom`/`from_le_bytes`/`checked_*`, strict provenance (`addr()`/`with_exposed_provenance`), inline-first `[T; N]` / `SmallVec`.
- **Kemurnian 4 crate inti:** `portable-executable`, `windows-runtime`, `linux-host`, dan `executable-runner` wajib tetap `#![no_std]`, bebas `std`/`libc`/grafis, Miri-verified (`portable-executable` + `windows-runtime`), **NTSync-only**, dan **Wayland-only**.
- **Nol hardcode game & batas 1A:** Dilarang melakukan percabangan berdasarkan `"StarRail.exe"` atau `"HoYoKProtect"`; semua perilaku opt-in bersifat generik. Jika bukti live memaksa `DriverMode::Host` yang menuntut `TEB↔KPCR` GS-switching, trap `SIGILL`, atau data-export/struct internal kernel (`ExEventObjectType`, `KTHREAD`, `MDL`, `DPC`), hentikan eskalasi kernel dan catat sebagai target M5 (keputusan 1A).

## Review Focus

1. **Frame-based SEH `RaiseException(0xE06D7363)` & urutan unwind `RtlUnwindEx`:** `RtlVirtualUnwind` wajib mengembalikan alamat language handler + `handler_data` saat `UNW_FLAG_EHANDLER`/`UNW_FLAG_UHANDLER` cocok, `RaiseException` wajib melintasi frame `.pdata` dan memanggil language handler dengan `DISPATCHER_CONTEXT` valid, `RtlUnwindEx` wajib memanggil `UNW_FLAG_UHANDLER` dengan `EXCEPTION_UNWINDING` (`0x2`) pada frame perantara dan `EXCEPTION_UNWINDING | EXCEPTION_TARGET_UNWIND` (`0x22`) pada frame target dengan batas `512` frame anti-siklus, dan exception tak tertangani tetap mencetak `[UNHANDLED]` + exit `1` — diuji di Task 1, Task 2, Task 4.
2. **Isolasi handle Virtual SCM, double-close, & deferred `DeleteService`:** `ServiceManagerHandle` (tag bit atas `0x534D_...`) dan `ServiceHandle` (tag bit atas `0x5356_...`) tidak boleh bertabrakan dengan `HandleTable` kernel atau satu sama lain, wajib menolak handle tertutup/salah jenis (`ERROR_INVALID_HANDLE`), mendukung `DeleteService` tertunda hingga handle terakhir ditutup (menolak `StartServiceW` pada service bertanda hapus dengan `ERROR_SERVICE_MARKED_FOR_DELETE = 1072`), dan mengisi `pcbBytesNeeded` + `ERROR_MORE_DATA` (`234`) / `ERROR_INSUFFICIENT_BUFFER` (`122`) bila buffer `QueryServiceStatusEx`/`EnumServicesStatusExW` terlalu kecil — diuji di Task 1 & Task 3.
3. **Keamanan parsing `DeviceNamespace` vs path DOS & traversal:** `parse_device_path` wajib mengenali `\\.\<nama>` dan `\\?\<nama>` case-insensitive, tetapi **dilarang** menangkap path drive extended (`\\?\C:\foo`), nama kosong (`\\.\`), atau path traversal (`\\.\..\etc\passwd`) sebagai perangkat virtual; `CreateFileA/W` pada perangkat `\\.\Unknown` yang belum terdaftar wajib mengembalikan `INVALID_HANDLE_VALUE` (`ERROR_FILE_NOT_FOUND`) tanpa jatuh ke filesystem host — diuji di Task 1 & Task 3.
4. **Validasi batas buffer ABI `GetFileInformationByHandleEx` & `K32GetModuleInformation`:** Menolak pointer null, buffer terlalu kecil, handle invalid, dan `FileInfoByHandleClass` tak dikenal tanpa menulis keluar batas, dengan compile-time `size_of`/`offset_of!` asserts pada `FileBasicInfoLayout` (40B), `FileStandardInfoLayout` (24B), `FileAttributeTagInfoLayout` (8B), dan `ModuleInfoLayout` (24B) — diuji di Task 2.
5. **Validasi CLI `--driver-mode`, presedensi env, & batas jujur uji live 1A:** Kedua runner wajib default ke `DriverMode::Safe`, menolak `--driver-mode=bogus` dengan exit code `2`, mendahulukan CLI di atas `WIN64_DRIVER_MODE`, meneruskan `--driver-mode=...` ke proses anak, membersihkan `/tmp/hsr_m4*` + 0 proses zombie, dan mencatat batas aktual DX11 / `mhypbase.dll` / 1A secara faktual di laporan Wave 4B — diuji di Task 3, Task 4, Task 5.

---

### Task 1: `windows-runtime` — `ServiceTable`, `DeviceNamespace`, `DriverMode`, `HandleEntry::VirtualDevice`, & Parser Handler `.pdata` (`#![no_std]`, Miri-Verified)

**Files:**
- Create: `crates/windows-runtime/src/service_table.rs`
- Create: `crates/windows-runtime/src/device_namespace.rs`
- Modify: `crates/windows-runtime/src/compat_config.rs` (tambah `DriverMode`, `parse_driver_mode`, field `driver_mode` pada `CompatOptions`)
- Modify: `crates/windows-runtime/src/handle_table.rs` (tambah `HandleEntry::VirtualDevice(DeviceId)`)
- Modify: `crates/windows-runtime/src/unwind.rs` (tambah `UNW_FLAG_EHANDLER`, `UNW_FLAG_UHANDLER`, `UnwindHandlerKind`, `UnwindHandlerInfo`, `parse_unwind_handler`, `DispatcherContext`)
- Modify: `crates/windows-runtime/src/lib.rs` (deklarasi & re-export semua tipe baru)

**Interfaces:**
- Consumes: `RelativeVirtualAddress`, `SmallVec`, `UnwindInfoHeader`, `UnwindError`, `CompatConfigError`
- Produces:
  - `windows_runtime::service_table::{ServiceManagerHandle, ServiceHandle, ServiceState, ServiceType, ServiceStartType, ServiceError, ServiceStatusLayout, ServiceStatusProcessLayout, ServiceRecordView, ServiceTable}`
    - `ServiceStatusLayout` (`#[repr(C)]`, 28B): `service_type`, `current_state`, `controls_accepted`, `win32_exit_code`, `service_specific_exit_code`, `check_point`, `wait_hint` (semua `u32`).
    - `ServiceStatusProcessLayout` (`#[repr(C)]`, 36B): 7 field `u32` di atas + `process_id: u32` + `service_flags: u32`.
    - `ServiceTable`: `open_sc_manager() -> Result<ServiceManagerHandle, ServiceError>`, `create_service(scm, name, display, service_type, start_type, binary_path) -> Result<ServiceHandle, ServiceError>`, `open_service(scm, name) -> Result<ServiceHandle, ServiceError>`, `start_service(handle) -> Result<ServiceRecordView<'_>, ServiceError>`, `control_service(handle, control_code) -> Result<ServiceStatusLayout, ServiceError>`, `change_service_config(handle, service_type, start_type, binary_path) -> Result<(), ServiceError>`, `delete_service(handle) -> Result<(), ServiceError>`, `query_service_status(handle) -> Result<ServiceStatusLayout, ServiceError>`, `query_service_status_process(handle, pid) -> Result<ServiceStatusProcessLayout, ServiceError>`, `enum_services(scm) -> Result<SmallVec<[(&str, &str, ServiceStatusProcessLayout); 8]>, ServiceError>`, `close_handle(raw: u64) -> bool`.
  - `windows_runtime::device_namespace::{DeviceId, DeviceNamespace, DeviceRecordView, parse_device_path}`
    - `parse_device_path(raw_path: &str) -> Option<&str>`: ekstrak `<nama>` dari `\\.\<nama>` atau `\\?\<nama>`, tolak `\\?\C:\...`, kosong, `\`, `/`, atau `..`.
    - `DeviceNamespace`: `register(&mut self, device_name: &str, owner_service: Option<&str>) -> Option<DeviceId>`, `unregister_by_service(&mut self, service_name: &str)`, `open(&mut self, device_name: &str) -> Option<DeviceId>`, `close(&mut self, id: DeviceId) -> bool`, `get(&self, id: DeviceId) -> Option<DeviceRecordView<'_>>`.
  - `windows_runtime::compat_config::{DriverMode, parse_driver_mode}` (`DriverMode::Safe` default, `DriverMode::Host`).
  - `windows_runtime::handle_table::HandleEntry::VirtualDevice(DeviceId)`.
  - `windows_runtime::unwind::{UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UnwindHandlerKind, UnwindHandlerInfo, DispatcherContext, parse_unwind_handler}` (`DispatcherContext` `#[repr(C)]`, 80B, compile-time asserts pada seluruh offset `control_pc=0x00`, `image_base=0x08`, `function_entry=0x10`, `establisher_frame=0x18`, `target_ip=0x20`, `context_record=0x28`, `language_handler=0x30`, `handler_data=0x38`, `history_table=0x40`, `scope_index=0x48`).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/windows-runtime/src/service_table.rs`:
  - `service_table_lifecycle_deferred_delete_and_handle_isolation`: uji `open_sc_manager` → `create_service` (tolak duplikat `AlreadyExists`) → `open_service` (case-insensitive) → `start_service` (`Running`) → `query_service_status_process` (verifikasi 36B & `SERVICE_RUNNING = 4`) → `change_service_config` → `delete_service` (tetap bisa `query` sementara handle kedua masih buka, tetapi `start_service` gagal `MarkedForDelete` dan `open_service` gagal `MarkedForDelete`; setelah semua handle ditutup baru hilang dari tabel) → double `close_handle` mengembalikan `false` (Review Focus #2).
- `crates/windows-runtime/src/device_namespace.rs`:
  - `device_namespace_parse_rejects_dos_drive_and_traversal_and_tracks_open_refs`: pastikan `parse_device_path(r"\\.\MyDrv") == Some("MyDrv")`, `parse_device_path(r"\\?\MyDrv") == Some("MyDrv")`, sedangkan `r"\\?\C:\file.txt"`, `r"\\.\"`, `r"\\.\..\etc"`, `r"\\.\a\b"`, dan `r"C:\test"` mengembalikan `None`; uji `register` → `open` (case-insensitive) → `get` → `close` → `unregister_by_service` (Review Focus #3).
- `crates/windows-runtime/src/compat_config.rs`:
  - `compat_config_driver_mode_defaults_safe_and_parses_safe_or_host`: pastikan `CompatOptions::default().driver_mode == DriverMode::Safe`, `parse_driver_mode("safe") == Ok(DriverMode::Safe)`, `parse_driver_mode("HOST") == Ok(DriverMode::Host)`, `parse_driver_mode("bogus").is_err()` (Review Focus #5).
- `crates/windows-runtime/src/unwind.rs`:
  - `parse_unwind_handler_extracts_ehandler_uhandler_and_skips_chaininfo`: uji buffer `UNWIND_INFO` dengan jumlah kode ganjil (verifikasi padding 2-byte sebelum RVA handler!) untuk `UNW_FLAG_EHANDLER`, `UNW_FLAG_UHANDLER`, tanpa flag (`Ok(None)`), `UNW_FLAG_CHAININFO` (`Ok(None)`), dan buffer terpotong (`Err(UnwindError::TruncatedInfo)`) (Review Focus #1).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p windows-runtime -- service_table_lifecycle device_namespace_parse compat_config_driver_mode parse_unwind_handler`
Expected: FAIL (modul/fungsi belum ada).

- [ ] **Step 3: Implementasikan `service_table.rs`, `device_namespace.rs`, `DriverMode`, `HandleEntry::VirtualDevice`, `parse_unwind_handler` + `DispatcherContext`, dan re-export di `lib.rs`**

- Pastikan seluruh struct ABI memiliki `#[repr(C)]` fixed-width dan `const _: () = assert!(...)`.
- Pada `service_table.rs`: gunakan tag bit atas berbeda (`SCM_HANDLE_TAG = 0x534D_0000_0000_0000`, `SVC_HANDLE_TAG = 0x5356_0000_0000_0000`) plus counter generasi sehingga mustahil bentrok dengan `HandleTable` (yang bit `32..64`-nya selalu `0`).
- Pada `parse_unwind_handler`: hitung `aligned_codes = usize::from(header.count_of_codes).checked_add(1)? & !1`, `rva_offset = 4 + aligned_codes * 2`, baca 4 byte `u32::from_le_bytes` sebagai `RelativeVirtualAddress`, dan `handler_data_offset = rva_offset + 4`.

- [ ] **Step 4: Jalankan unit test, Miri (tertarget), dan Clippy pada `windows-runtime`**

Run:
```bash
cargo test -p windows-runtime && \
cargo +nightly miri test -p windows-runtime -- service_table device_namespace compat_config unwind handle_table && \
cargo clippy -p windows-runtime --all-targets -- -D warnings
```
Expected: 100% PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit Task 1**

```bash
git add crates/windows-runtime/
git commit -m "feat(windows-runtime): add ServiceTable, DeviceNamespace, DriverMode, and x64 unwind handler parser"
```

---

### Task 2: `linux-host` — Frame-Based x64 SEH / C++ Unwind (`0xE06D7363`) & Promosi 3 Blocker Stub Wave 4A

**Files:**
- Modify: `crates/linux-host/src/win64_api.rs` (`win64_rtl_virtual_unwind`, `raise_exception_impl`, `win64_rtl_unwind_ex`, serta tambah `get_file_fd_for_handle` helper internal bila dibutuhkan)
- Modify: `crates/linux-host/src/kernel32_wave3a.rs` (implementasi `k32_get_file_information_by_handle_ex`, `k32_get_locale_info_ex`, `k32_get_module_information` + route di `resolve_kernel32_wave3a_symbol`)
- Modify: `crates/linux-host/src/kernel32_wave3a_stubs.rs` (hapus 3 entri stub yang dipromosikan agar nol `dead_code`)
- Modify: `crates/linux-host/src/module_loader.rs` (tambah helper `module_info_for_handle(ModuleHandle) -> Option<(u64, u32, u64)>` untuk `K32GetModuleInformation`: `(base, size_of_image, entry_point)`)
- Modify: `crates/linux-host/src/syscall.rs` (tambah `sys_fstat_info(fd) -> Result<LinuxStatInfo, Errno>` bila hanya `sys_fstat_size` yang ada saat ini)

**Interfaces:**
- Consumes: Task 1 (`UNW_FLAG_EHANDLER`, `UNW_FLAG_UHANDLER`, `UnwindHandlerKind`, `parse_unwind_handler`, `DispatcherContext`)
- Produces:
  - `win64_rtl_virtual_unwind`: mengembalikan alamat language handler `image_base + handler_rva` (atau `0`) dan mengisi `*handler_data = unwind_info_va + handler_data_offset` saat `handler_type` cocok dengan `UNW_FLAG_EHANDLER`/`UNW_FLAG_UHANDLER`.
  - `raise_exception_impl`: berjalan VEH → frame-based `.pdata` walk (maks `512` frame), memanggil language handler `extern "win64" fn(*mut ExceptionRecord, u64, *mut X64Context, *mut DispatcherContext) -> u32`, menghormati `EXCEPTION_CONTINUE_EXECUTION (0)` (restore konteks) vs `EXCEPTION_CONTINUE_SEARCH (1)` (lanjut frame), dan fallback `[UNHANDLED]` + `sys_exit_group(1)`.
  - `win64_rtl_unwind_ex`: batas `512` frame, memanggil `UNW_FLAG_UHANDLER` pada frame perantara (`EXCEPTION_UNWINDING = 0x2`) dan pada frame target (`EXCEPTION_UNWINDING | EXCEPTION_TARGET_UNWIND = 0x22`), lalu `restore_and_jump_x64_context`.
  - `kernel32.dll!GetFileInformationByHandleEx` (`FileBasicInfo = 0` 40B, `FileStandardInfo = 1` 24B, `FileAttributeTagInfo = 9` 8B), `kernel32.dll!GetLocaleInfoEx`, `kernel32.dll!K32GetModuleInformation` (`ModuleInfoLayout` 24B).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/linux-host/src/win64_api.rs`:
  - `win64_api_rtl_virtual_unwind_returns_ehandler_and_handler_data_pointer`: bangun modul PE mini terpetakan dengan `UNWIND_INFO` bertanda `UNW_FLAG_EHANDLER` + 4-byte `handler_rva` + 4-byte `handler_data_magic`, panggil `win64_rtl_virtual_unwind(UNW_FLAG_EHANDLER, ...)`, verifikasi return `== image_base + handler_rva` dan `*(handler_data as *const u32) == handler_data_magic`, serta `win64_rtl_virtual_unwind(UNW_FLAG_UHANDLER, ...)` mengembalikan `0` (Review Focus #1).
- `crates/linux-host/src/kernel32_wave3a.rs`:
  - `kernel32_wave3a_file_info_ex_locale_ex_and_module_info_validate_abi_and_buffers`:
    - Buka file temporer, uji `GetFileInformationByHandleEx` untuk `FileBasicInfo (0)`, `FileStandardInfo (1)` (cek `end_of_file` cocok dengan ukuran file!), `FileAttributeTagInfo (9)`, dan tolak buffer kecil (`ERROR_BAD_LENGTH = 24`), null, handle invalid (`ERROR_INVALID_HANDLE`), serta class tak didukung (`ERROR_INVALID_PARAMETER`) (Review Focus #4).
    - Uji `GetLocaleInfoEx` dengan `"en-US"` / null untuk `LOCALE_SNAME (0x5C)`, `LOCALE_SISO639LANGNAME (0x59)`, `LOCALE_SISO3166CTRYNAME (0x5A)`, dan query ukuran (`cchData == 0`).
    - Uji `K32GetModuleInformation` untuk modul terpetakan vs buffer `< 24` (`ERROR_INSUFFICIENT_BUFFER`) & handle tidak valid (Review Focus #4).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- win64_api_rtl_virtual_unwind_returns_ehandler kernel32_wave3a_file_info_ex_locale_ex`
Expected: FAIL.

- [ ] **Step 3: Implementasikan frame-based SEH/C++ unwind & 3 API `kernel32.dll`**

- Pada `win64_rtl_virtual_unwind`: baca `parse_unwind_handler` hanya pada `depth == 0` (frame leaf/primary; jangan mewarisi handler dari chaininfo di luar aturan PE/COFF, kecuali `handler_type` cocok) dan hitung `unwind_info_va = image_base + current_rf.unwind_data.as_u32()` + `handler_data_offset` memakai `checked_add`.
- Pada `raise_exception_impl`: pastikan `dispatch_ctx` dimulai dari `*context_ptr`, dan pastikan tidak ada lock `ACTIVE_RUNTIME` yang dipegang saat memanggil `language_handler` (karena `__CxxFrameHandler3/4` akan memanggil `RtlUnwindEx`, `HeapAlloc`, dsb.). Gunakan konstanta `MAX_SEH_WALK_FRAMES = 512` dan hentikan loop segera bila `(ctx.rip, ctx.rsp)` tidak berubah.
- Pada `win64_rtl_unwind_ex`: buat `ExceptionRecord` lokal dengan kode `0xC000_0027` (`STATUS_UNWIND`) bila `exception_record.is_null()`, set `EXCEPTION_UNWINDING (0x2)` di salinan lokal, tambahkan `EXCEPTION_TARGET_UNWIND (0x20)` ketika `target_frame != 0 && establisher >= target_frame`, panggil `language_handler` bila non-nol pada kedua kasus, dan saat mencapai `target_frame` pulihkan `prev_ctx` sebelum melompat ke `target_ip`.
- Hapus 3 stub lama dari `kernel32_wave3a_stubs.rs` (`stub_get_file_information_by_handle_ex`, `stub_get_locale_info_ex`, `stub_k32_get_module_information`) agar tidak melanggar `dead_code = "deny"`.

- [ ] **Step 4: Verifikasi seluruh test `linux-host` dan Clippy**

Run:
```bash
cargo test -p linux-host && \
cargo clippy -p linux-host --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 2**

```bash
git add crates/linux-host/
git commit -m "feat(linux-host): add frame-based x64 SEH/C++ exception dispatch and promote file/locale/module info APIs"
```

---

### Task 3: `linux-host` + Runners — Virtual SCM `advapi32.dll`, `DeviceNamespace` di `CreateFile`/`DeviceIoControl`, & CLI `--driver-mode=safe|host`

**Files:**
- Create: `crates/linux-host/src/scm_device_api.rs` (11 fungsi SCM `advapi32.dll` + helper routing `DeviceNamespace` & `DeviceIoControl` + logging `[SCM]`/`[DEVIO]`)
- Modify: `crates/linux-host/src/lib.rs` (deklarasi `pub mod scm_device_api;` + re-export `DriverMode`, `parse_driver_mode`)
- Modify: `crates/linux-host/src/win64_api.rs` (tambah `service_table: ServiceTable`, `device_namespace: DeviceNamespace`, `driver_mode: DriverMode` pada `RuntimeState`; arahkan `create_file_common`, `win64_device_io_control`, `close_handle_inner`, dan `Drop` untuk `HandleEntry::VirtualDevice`)
- Modify: `crates/linux-host/src/os_builtins_wave3a.rs` (ganti 11 stub SCM dengan handler dari `scm_device_api.rs`; hapus 11 `define_traced_stub!` SCM lama agar nol `dead_code`)
- Modify: `crates/executable-runner/src/cli.rs` & `crates/executable-runner/src/main.rs` (tambah `--driver-mode=safe|host`, plus aktifkan `loader_trace = MissesOnly` saat `--trace-symbols` untuk konsistensi dengan `wayland-runner`)
- Modify: `crates/wayland-runner/src/main.rs` (tambah `--driver-mode=safe|host` + env fallback `WIN64_DRIVER_MODE` + forward ke `forwarded_flags`)

**Interfaces:**
- Consumes: Task 1 (`ServiceTable`, `DeviceNamespace`, `DriverMode`, `parse_driver_mode`, `parse_device_path`, `HandleEntry::VirtualDevice`)
- Produces:
  - 11 fungsi `advapi32.dll`: `OpenSCManagerW`, `OpenServiceW`, `CreateServiceW`, `StartServiceW`, `ControlService`, `DeleteService`, `ChangeServiceConfigW`, `QueryServiceStatus`, `QueryServiceStatusEx`, `EnumServicesStatusExW`, `CloseServiceHandle` (log `[SCM] ...` ke `stderr`).
  - `CreateFileA/W("\\.\<name>")` → `HandleEntry::VirtualDevice(DeviceId)` (atau `INVALID_HANDLE_VALUE` + `ERROR_FILE_NOT_FOUND` bila perangkat tidak terdaftar, tanpa jatuh ke filesystem host).
  - `DeviceIoControl` pada `VirtualDevice` → mencetak `[DEVIO] dev="<nama>" ioctl=0x<kode> in=<n> out=<m>` ke `stderr`, menulis `*bytes_returned = 0`, dan mengembalikan respons terkontrol sesuai `DriverMode`.
  - CLI `win64-runner run --driver-mode=safe|host ...` dan `win64-wayland-runner run --driver-mode=safe|host ...` (env fallback `WIN64_DRIVER_MODE=safe|host`, default `safe`, nilai invalid ditolak exit `2`).

- [ ] **Step 1: Tulis unit test yang gagal terlebih dahulu (RED)**

- `crates/linux-host/src/scm_device_api.rs`:
  - `scm_device_api_full_lifecycle_registers_virtual_device_and_handles_devio`: jalankan siklus penuh via `RuntimeState` (`OpenSCManagerW` → `CreateServiceW("Wave4BTestDrv", SERVICE_KERNEL_DRIVER, r"C:\test.sys")` → `StartServiceW` → `QueryServiceStatusEx` (uji buffer terlalu kecil → `ERROR_INSUFFICIENT_BUFFER` + `bytes_needed == 36`, lalu buffer 36B → `SERVICE_RUNNING`) → `EnumServicesStatusExW` → `CreateFileW(r"\\.\Wave4BTestDrv")` → `DeviceIoControl` → `CloseHandle` → `ControlService(STOP)` → `DeleteService` → `CloseServiceHandle`), dan pastikan `CreateFileW(r"\\.\NotRegistered")` gagal `INVALID_HANDLE_VALUE` dengan `ERROR_FILE_NOT_FOUND` (Review Focus #2 & #3).
- `crates/executable-runner/src/cli.rs` (atau unit test di `linux-host` + E2E di Task 4):
  - Pastikan `parse_args` menerima `--driver-mode=safe` & `--driver-mode=host` dan menolak `--driver-mode=invalid` (Review Focus #5).

- [ ] **Step 2: Jalankan test untuk memastikan gagal (RED)**

Run: `cargo test -p linux-host -- scm_device_api_full_lifecycle`
Expected: FAIL (modul `scm_device_api` belum ada).

- [ ] **Step 3: Implementasikan `scm_device_api.rs`, integrasi `RuntimeState` + `os_builtins_wave3a.rs`, dan wiring CLI `--driver-mode` di kedua runner**

- Saat `StartServiceW` berjalan untuk service dengan `service_type & 0x1 != 0` (`SERVICE_KERNEL_DRIVER`) di `DriverMode::Safe`, otomatis daftarkan nama service tersebut ke `state.device_namespace` (serta hapus dari `device_namespace` saat `ControlService(SERVICE_CONTROL_STOP)` atau `DeleteService` selesai).
- Pada `create_file_common` (`win64_api.rs`): periksa `parse_device_path(path)` **sebelum** `filesystem().open_file(...)`; bila `Some(dev_name)`, lakukan lookup pada `state.device_namespace.open(dev_name)`. Jangan pernah jatuh ke filesystem host untuk path `\\.\...`!
- Pada `win64_api.rs`: di `close_handle_inner` dan `Drop for RuntimeState`, tambahkan lengan `HandleEntry::VirtualDevice(dev_id) => { self.device_namespace.close(dev_id); ... }`.
- Pada `os_builtins_wave3a.rs`: hapus 11 `define_traced_stub!` SCM lama dan arahkan resolver `advapi32.dll` ke `crate::scm_device_api::*`.

- [ ] **Step 4: Verifikasi unit test `linux-host`, `wayland-runner`, dan Clippy workspace**

Run:
```bash
cargo test -p linux-host -p wayland-runner && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: PASS penuh, 0 warning.

- [ ] **Step 5: Commit Task 3**

```bash
git add crates/linux-host/ crates/executable-runner/ crates/wayland-runner/
git commit -m "feat(m4-wave4b): wire Virtual SCM advapi32, DeviceNamespace DeviceIoControl, and --driver-mode CLI"
```

---

### Task 4: Fixture PE64 Wave 4B (`SEH/C++ 0xE06D7363` + Virtual SCM + `DeviceIoControl`) & E2E Tests

**Files:**
- Create: `fixtures/windows-m4/advapi32_m4.def` (ekspor 11 simbol SCM `advapi32.dll`)
- Modify: `fixtures/windows-m4/kernel32_m4.def` (tambah `RaiseException`, `RtlUnwindEx`, `CreateFileW`, `DeviceIoControl`, `CloseHandle`, `GetLastError`, `GetFileInformationByHandleEx`, `GetLocaleInfoEx`, `K32GetModuleInformation`, `GetCurrentProcess`, `GetModuleHandleW`)
- Create: `fixtures/windows-m4/wave4b_seh_scm_devio_test.c`
- Modify: `fixtures/windows-m4/build_m4_fixtures.sh` (bangun juga `wave4b_seh_scm_devio_test.exe`)
- Modify: `crates/executable-runner/tests/end_to_end.rs` (tambah `wave_four_b_seh_scm_and_device_io_passes_e2e` & `wave_four_b_cli_rejects_invalid_driver_mode`)

**Interfaces:**
- Consumes: Task 1–3 (frame-based SEH `RaiseException`/`RtlVirtualUnwind`/`RtlUnwindEx`, 3 API `kernel32.dll`, 11 API SCM `advapi32.dll`, `CreateFileW("\\.\*")` + `DeviceIoControl`, `--driver-mode=safe|host`)
- Produces:
  - Fixture PE64 `fixtures/windows-m4/build/wave4b_seh_scm_devio_test.exe` memverifikasi:
    1. Frame-based SEH: fungsi ber-`__try`/`__except` (atau assembly x64 `.seh_proc`/`.seh_handler` dengan handler C yang memanggil `RtlUnwindEx`) menangkap `RaiseException(0xE06D7363, 1, ...)` DAN menjalankan `UNW_FLAG_UHANDLER` frame perantara sebelum melanjutkan eksekusi normal!
    2. `GetLocaleInfoEx` (`"en-US"` → non-nol) & `K32GetModuleInformation` (`lpBaseOfDll == hMod`, `SizeOfImage > 0`).
    3. Siklus penuh Virtual SCM (`OpenSCManagerW` → `CreateServiceW("Wave4BProbe", SERVICE_KERNEL_DRIVER, ...)` → `OpenServiceW` → `StartServiceW` → `QueryServiceStatusEx` == `SERVICE_RUNNING` → `ChangeServiceConfigW` → `EnumServicesStatusExW` → `CreateFileW(L"\\\\.\\Wave4BProbe")` → `DeviceIoControl` → `CloseHandle` → `ControlService(STOP)` → `DeleteService` → `CloseServiceHandle`).
    4. `CreateFileW(L"\\\\.\\UnknownProbe4B") == INVALID_HANDLE_VALUE`.
    5. Mencetak `PASS: wave4b-complete` dan keluar dengan kode `0`.

- [ ] **Step 1: Buat fixture `wave4b_seh_scm_devio_test.c`, perbarui `.def` & `build_m4_fixtures.sh`, lalu bangun fixture**

Run: `bash fixtures/windows-m4/build_m4_fixtures.sh`
Expected: `wave4b_seh_scm_devio_test.exe` terbangun bersih tanpa warning linker, dan `llvm-readobj --unwind fixtures/windows-m4/build/wave4b_seh_scm_devio_test.exe` menampilkan entri `.pdata` dengan `EHandler`/`UHandler`.

- [ ] **Step 2: Tambah E2E tests di `crates/executable-runner/tests/end_to_end.rs`**

- `wave_four_b_seh_scm_and_device_io_passes_e2e`:
  - Jalankan `win64-wayland-runner run --driver-mode=safe fixtures/windows-m4/build/wave4b_seh_scm_devio_test.exe`.
  - Pastikan exit `0`, stdout memuat `"SEH_CAUGHT=1"`, `"UNWIND_CLEANUP=1"`, `"PASS: wave4b-complete"`, dan stderr memuat `"[SCM]"` (`Wave4BProbe`) serta `"[DEVIO]"` (`Wave4BProbe`).
- `wave_four_b_cli_rejects_invalid_driver_mode`:
  - Jalankan `win64-runner run --driver-mode=bogus ...` dan `win64-wayland-runner run --driver-mode=bogus ...`, pastikan keduanya mengembalikan exit code `2` (Review Focus #5).

- [ ] **Step 3: Build release workspace, jalankan seluruh test workspace & Clippy**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: 100% PASS, 0 warning.

- [ ] **Step 4: Commit Task 4**

```bash
git add fixtures/windows-m4/ crates/executable-runner/tests/end_to_end.rs
git commit -m "test(m4-wave4b): add SEH/C++ unwind, Virtual SCM, and DeviceIoControl E2E fixture"
```

---

### Task 5: Uji Boot Live `StarRail.exe` (15s → 60s), Triage DX11 / `mhypbase.dll` & Evaluasi Batas 1A, Laporan Wave 4B, & Final Review `pro`

**Files:**
- Modify (sesuai temuan empiris live): file terkait di `crates/linux-host/src/` dan/atau `crates/wayland-runner/src/` (maks 2 iterasi TDD RED→GREEN terfokus, nol hardcode nama game)
- Create: `docs/superpowers/reports/2026-12-29-milestone4-wave4b-report.md`

**Interfaces:**
- Consumes: Task 1–4 (frame-based SEH/C++ unwind, 3 API `kernel32.dll`, Virtual SCM, `DeviceNamespace`, `--driver-mode=safe|host`)
- Produces:
  - Hasil empiris live `StarRail.exe` pasca-SEH (`15s` lalu `60s`), termasuk apakah jendela Wayland + DXVK DX11 terbuka dan daftar exact panggilan `[SCM]`/`[DEVIO]` dari `mhypbase.dll`
  - Evaluasi tegas **Keputusan 1A** (apakah `DriverMode::Safe` lolos, apakah butuh penyelarasan respons `Safe`, atau apakah `HoYoKProtect.sys` memaksa emulasi kernel M5)
  - Laporan Wave 4B lengkap + verifikasi penuh workspace + final review `pro`

- [ ] **Step 1: Jalankan uji boot live `StarRail.exe` 15 detik dengan DXVK v3.2.1 + `--driver-mode=safe` + `--trace-loader`**

```bash
rm -rf /tmp/hsr_m4_prefix && mkdir -p /tmp/hsr_m4_prefix/drive_c/windows/system32 && \
cp -f /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/dxgi.dll \
      /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/d3d11.dll \
      /tmp/hsr_m4_prefix/drive_c/windows/system32/ && \
timeout 15s env WIN64_PREFIX=/tmp/hsr_m4_prefix \
  WIN64_PARENT_PROCESS=steam.exe \
  BLOCK_FIRST_REQ=1 \
  STUB_WINTRUST=1 \
  ./target/release/win64-wayland-runner run \
  --driver-mode=safe \
  --drive=D=/mnt/SSD_Data/GAME/HSR \
  --trace-loader \
  --trace-module=dxgi,d3d11,advapi32,wintrust,ws2_32,winhttp \
  /mnt/SSD_Data/GAME/HSR/StarRail.exe > /tmp/hsr_m4_4b_15s.log 2>&1; echo "RC=$?"
```
Periksa `/tmp/hsr_m4_4b_15s.log` untuk `[UNHANDLED]`, `[CRASH]`, `[LOAD-MISS]`, `[PROC-MISS]`, `[STUB]`, `[SCM]`, `[DEVIO]`, serta pesan DXVK/Wayland.

- [ ] **Step 2: Maks 2 iterasi perbaikan TDD terarah (RED→GREEN) → naikkan ke uji 60 detik → evaluasi batas 1A**

- Untuk setiap blocker empiris nyata (mis. stub yang langsung memicu crash/exception atau respons `DriverMode::Safe` pada `[SCM]`/`[DEVIO]` sesuai trace `mhypbase.dll`), tulis unit test gagal dulu (RED), implementasikan perbaikan generik minimal, pastikan GREEN, rebuild release, dan uji ulang `15s`.
- Begitu lolos crash awal, jalankan uji **60 detik** (`timeout 60s`) untuk mengamati presentasi frame DX11 Wayland, jejak `[SCM]`/`[DEVIO]`, dan apakah `mhypbase.dll` lolos atau memicu batas 1A.
- Pastikan tidak ada proses zombie (`ps`), lalu bersihkan `/tmp/hsr_m4_prefix` dan seluruh `/tmp/hsr_m4_*.log` (Review Focus #5).

- [ ] **Step 3: Jalankan gerbang kualitas penuh & audit statis `AGENTS.md`**

Run:
```bash
cargo build --release --workspace && \
cargo test --workspace && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo clippy --workspace --all-targets -- -D warnings && \
readelf -d target/release/win64-runner | head -n 10
```
Verifikasi: 0 `#[allow]`, 0 `.unwrap()`/`.expect()` di 4 crate inti, 0 `libc`/grafis di 4 crate inti, 0 kebocoran `dolphin`/`shadow`.

- [ ] **Step 4: Tulis laporan Wave 4B, commit, dan jalankan final whole-branch review `pro`**

- Tulis `docs/superpowers/reports/2026-12-29-milestone4-wave4b-report.md` (metrik kualitas, kronologi live 15s→60s, daftar exact `[SCM]`/`[DEVIO]`/`[LOAD-MISS]`/`[PROC-MISS]`/`[STUB]`, status DX11 Wayland, dan evaluasi keputusan 1A).
- Commit rencana + laporan + perbaikan live:
```bash
git add crates/ fixtures/windows-m4/ docs/superpowers/plans/2026-12-29-milestone4-wave4b-seh-virtual-scm-device-namespace.md docs/superpowers/reports/2026-12-29-milestone4-wave4b-report.md
git commit -m "feat(m4-wave4b): record live StarRail.exe SEH, Virtual SCM, and DeviceIoControl verification"
```
- Bangun paket review atas rentang `3a4170a..HEAD`, kirim ke reviewer independen `pro`, lalu lakukan 1 fix pass TDD untuk seluruh temuan Critical/Important.
