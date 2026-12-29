# Chromium Split-Plane IPC — Wave A Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Membangun fondasi IPC lintas-proses Wave A (ruang nama `.runtime-ipc` bebas batas `sun_path` 108 byte, Named Shared Memory `CreateFileMapping`/`OpenFileMapping`, Named Pipe `\\.\pipe\*` nyata via `AF_UNIX`, dan forwarding argumen CLI child PE) sehingga proses induk dan proses anak (seperti `ZFProxyWeb.dll` ↔ `ZFGameBrowser.exe`) dapat saling meluncurkan, membaca `GetCommandLineA/W`, bertukar pesan pipe, dan berbagi memori piksel.

**Architecture:** Tambahkan domain newtype `NamedPipeId` & `HandleEntry::NamedPipe` di `windows-runtime`, syscall Linux murni `eventfd2` & `memfd_create` + modul `ipc_namespace.rs` di `linux-host`, ganti stub `OpenFileMapping*`/`CreateNamedPipe*`/`ConnectNamedPipe`/`WaitNamedPipeW`/`PeekNamedPipe`/`SetNamedPipeHandleState` dengan backing file `MAP_SHARED` & `AF_UNIX` nyata, lalu aktifkan forwarding argumen CLI guest (`--` + `WIN64_GUEST_CMDLINE_UTF8` + `WIN64_IPC_ROOT`) di `executable-runner` dan `wayland-runner`.

**Tech Stack:** Rust `#![no_std]` (`windows-runtime`, `linux-host`, `executable-runner`), Rust `std` (`wayland-runner`), Linux syscalls (`AF_UNIX`, `SOCK_SEQPACKET`/`SOCK_STREAM`, `eventfd2`, `memfd_create`, `mmap(MAP_SHARED)`), `/dev/ntsync`.

**Spec:** `docs/superpowers/specs/2026-12-29-chromium-ipc-split-plane-design.md`

## Global Constraints

- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]` tanpa `std` maupun `libc`, dengan `portable-executable` dan `windows-runtime` lulus `cargo +nightly miri test`.
- Nol dependensi baru di `Cargo.toml`; nol hardcode nama game atau shim plugin; jangan sentuh repo `dolphin-proton`.
- Header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`; nol kata `dolphin`/`shadow` di luar header baris 1.
- Nol `#[allow(...)]`, nol `#![allow(...)]`, `dead_code = "deny"`, nol `.unwrap()`/`.expect()` di kode produksi maupun test (gunakan `match` / `let ... else { panic!(...) }`).
- Disiplin Tipe Data & ABI: newtype `#[repr(transparent)]` (`NamedPipeId`), fixed-width + `size_of` assert pada struct ABI, aritmetika aman (`checked_*`/`TryFrom`), komentar Linux kernel-doc + `// SAFETY:`.
- Setiap task mengikuti TDD ketat (RED → verify RED → GREEN → verify GREEN → commit) dan lulus `cargo test --workspace` serta `cargo clippy --workspace --all-targets -- -D warnings`.

## Review Focus

1. **Path `WIN64_PREFIX` panjang (>100 byte) saat `bind`/`connect` `AF_UNIX`:** `bind_unix_socket_in_dir` & `connect_unix_socket_in_dir` wajib otomatis beralih ke `/proc/self/fd/<dirfd>/p_<16hex>.sock` sehingga tidak pernah gagal `ENAMETOOLONG` (diuji di Task 1).
2. **`CreateFileMappingA/W` membuka ulang nama yang sudah ada:** `GetLastError()` wajib bernilai `ERROR_ALREADY_EXISTS (183)`, ukuran `0` memakai ukuran `fstat` existing, dan `MapViewOfFile` memetakan dengan `MAP_SHARED` (diuji di Task 2).
3. **`ConnectNamedPipe` sinkron dibatalkan oleh `CloseHandle` / `DisconnectNamedPipe`:** `poll([listener_fd, cancel_eventfd])` wajib segera bangun dan mengembalikan `0` + `ERROR_OPERATION_ABORTED (995)` tanpa timeout 200 ms palsu; jika client sudah connect lebih dulu, mengembalikan `0` + `ERROR_PIPE_CONNECTED (535)` (diuji di Task 3).
4. **Peer pipe menutup koneksi & `PeekNamedPipe` non-destruktif:** `PeekNamedPipe` melaporkan byte tersedia tanpa mengonsumsi data, dan `ReadFile`/`WriteFile` setelah peer tutup menghasilkan `ERROR_BROKEN_PIPE (109)` tanpa SIGPIPE (`MSG_NOSIGNAL`) (diuji di Task 3).
5. **Quoting argumen CLI guest & pemisahan flag `--`:** `WIN64_GUEST_CMDLINE_UTF8` mempertahankan tanda kutip ganda dan switch `--type=renderer` / `--zfb-channel=...` secara bit-exact tanpa salah diurai sebagai flag runner, serta `FlatLegacy` memakai direktori sementara `$XDG_RUNTIME_DIR`/`/tmp` (tidak mencemari direktori game) (diuji di Task 4).

---

### Task 1: `NamedPipeId`, `HandleEntry::NamedPipe`, Syscall IPC, & `ipc_namespace.rs`

**Files:**
- Modify: `crates/windows-runtime/src/nt_types.rs`
- Modify: `crates/windows-runtime/src/handle_table.rs`
- Modify: `crates/windows-runtime/src/lib.rs`
- Modify: `crates/linux-host/src/syscall.rs`
- Create: `crates/linux-host/src/ipc_namespace.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `FileDescriptor`, `Errno`, `sys_openat`, `sys_mkdirat`, `sys_close`, `sys_bind`, `sys_connect`, `sys_unlinkat` di `linux-host::syscall`.
- Produces:
  - `#[repr(transparent)] pub struct NamedPipeId(pub u32)` (`size_of == 4`) di `windows-runtime`.
  - `HandleEntry::NamedPipe(NamedPipeId)` di `windows-runtime::handle_table`.
  - `sys_eventfd2(initval: u32, flags: i32) -> Result<FileDescriptor, Errno>`, `sys_memfd_create(name_nul: &[u8], flags: u32) -> Result<FileDescriptor, Errno>`, konstanta `AF_UNIX`, `SOCK_STREAM`, `SOCK_SEQPACKET`, `SOCK_NONBLOCK`, `SOCK_CLOEXEC`, `MSG_PEEK`, `MSG_DONTWAIT`, `MSG_NOSIGNAL`, `EFD_NONBLOCK`, `EFD_CLOEXEC`, `MFD_CLOEXEC`, `O_DIRECTORY`, `O_PATH` di `linux-host::syscall`.
  - Modul `linux_host::ipc_namespace`:
    - `pub fn set_active_ipc_root(root: &[u8])`
    - `pub fn active_ipc_root() -> SmallVec<[u8; 256]>`
    - `pub fn ensure_ipc_subdirs(root: &[u8]) -> Result<(), Errno>`
    - `pub fn normalize_ipc_object_hash(raw: &str) -> u64`
    - `pub fn format_pipe_filename(raw: &str) -> SmallVec<[u8; 32]>` (`p_<16hex>.sock\0`)
    - `pub fn format_shm_filename(raw: &str) -> SmallVec<[u8; 32]>` (`s_<16hex>\0`)
    - `pub fn bind_unix_socket_in_dir(dir_nul: &[u8], file_nul: &[u8], sock_fd: FileDescriptor) -> Result<(), Errno>`
    - `pub fn connect_unix_socket_in_dir(dir_nul: &[u8], file_nul: &[u8], sock_fd: FileDescriptor) -> Result<(), Errno>`
    - `pub fn unlink_in_dir(dir_nul: &[u8], file_nul: &[u8]) -> Result<(), Errno>`

- [ ] **Step 1: Write the failing tests**

1. Di `crates/windows-runtime/src/handle_table.rs`, tambah test `handle_table_stores_and_removes_named_pipe_entry`: sisipkan `HandleEntry::NamedPipe(NamedPipeId(7))`, baca ulang, dan hapus.
2. Di `crates/linux-host/src/ipc_namespace.rs`, tambah test `ipc_namespace_hashes_case_insensitively_and_binds_over_108_byte_path`:
   - `normalize_ipc_object_hash(r"\\.\pipe\Tai-Channel-1")` == `normalize_ipc_object_hash(r"//./PIPE/tai-channel-1")`.
   - `normalize_ipc_object_hash(r"Global\ZfbBuf_42")` == `normalize_ipc_object_hash(r"local\zfbbuf_42")`.
   - Buat direktori sementara dengan panjang >110 byte di `/tmp/win64_ipc_long_...`, panggil `ensure_ipc_subdirs`, `bind_unix_socket_in_dir` pada socket `AF_UNIX`, `listen`, lalu `connect_unix_socket_in_dir` dari socket kedua, dan pastikan keduanya berhasil tanpa `ENAMETOOLONG`; uji juga `sys_eventfd2` + `sys_memfd_create` + `sys_ftruncate`; bersihkan direktori sementara.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p windows-runtime handle_table_stores_and_removes_named_pipe_entry && cargo test -p linux-host ipc_namespace`
Expected: FAIL (compile error karena `NamedPipeId`, `HandleEntry::NamedPipe`, `sys_eventfd2`, `sys_memfd_create`, dan `ipc_namespace` belum ada).

- [ ] **Step 3: Implement `NamedPipeId`, syscalls, and `ipc_namespace.rs`**

- Tambah `NamedPipeId(pub u32)` di `nt_types.rs`, `HandleEntry::NamedPipe(NamedPipeId)` di `handle_table.rs`, re-export di `lib.rs` (serta pastikan semua `match` pada `HandleEntry` di `linux-host` tetap exhaustive).
- Tambah `SYS_EVENTFD2 = 290`, `SYS_MEMFD_CREATE = 319`, `sys_eventfd2`, `sys_memfd_create`, dan konstanta socket/msg/eventfd di `crates/linux-host/src/syscall.rs`.
- Implementasikan `crates/linux-host/src/ipc_namespace.rs` (`#[repr(C)] struct SockAddrUn { sun_family: u16, sun_path: [u8; 108] }` dengan `size_of == 110`; fallback `/proc/self/fd/<dirfd>/<file>` bila `dir_len + 1 + file_len >= 100`).
- Catatan `dead_code = "deny"`: daftarkan modul `pub(crate) mod ipc_namespace;` dan pastikan fungsi-fungsi dipanggil oleh Task 2/3 atau diekspor `pub` di `linux_host::ipc_namespace` bila dipakai oleh `wayland-runner`.

- [ ] **Step 4: Run tests and Miri to verify they pass**

Run:
```bash
cargo +nightly miri test -p portable-executable -p windows-runtime && cargo test -p linux-host ipc_namespace
```
Expected: Miri 99+/99+ PASS, `ipc_namespace` PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/ crates/linux-host/src/syscall.rs crates/linux-host/src/ipc_namespace.rs crates/linux-host/src/lib.rs crates/linux-host/src/win64_api.rs
git commit -m "feat(ipc): add NamedPipeId, eventfd2/memfd_create syscalls, and sun_path-safe ipc_namespace"
```

---

### Task 2: Real Cross-Process Named Shared Memory (`CreateFileMappingA/W` & `OpenFileMappingA/W`)

**Files:**
- Modify: `crates/linux-host/src/kernel32_wave3a.rs`
- Modify: `crates/linux-host/src/kernel32_wave3a_stubs.rs`
- Modify: `crates/linux-host/src/cef_os_wave5b.rs`

**Interfaces:**
- Consumes: `ipc_namespace::{active_ipc_root, ensure_ipc_subdirs, format_shm_filename}`, `sys_memfd_create`, `sys_openat`, `sys_ftruncate`, `sys_fstat_size` dari Task 1.
- Produces:
  - `pub(crate) extern "win64" fn k32_open_file_mapping_w(desired_access: u32, inherit_handle: i32, name: *const u16) -> u64`
  - `pub(crate) extern "win64" fn k32_open_file_mapping_a(desired_access: u32, inherit_handle: i32, name: *const u8) -> u64`
  - Pembaruan `k32_create_file_mapping_w` & `k32_create_file_mapping_a` agar mendukung file backing `<ipc>/shm/s_<16hex>` untuk nama non-null dan `memfd_create` untuk anonim (`INVALID_HANDLE_VALUE` + `lpName == NULL`).

- [ ] **Step 1: Write the failing test**

Tambahkan test `kernel32_named_and_anonymous_file_mapping_share_memory_across_handles` di `crates/linux-host/src/kernel32_wave3a.rs`:
- Setel `set_active_ipc_root` ke direktori unik sementara di `/tmp/win64_shm_test_...`.
- Panggil `k32_create_file_mapping_a(u64::MAX, 0, 0x04, 0, 4096, c"Local\\ZfbTex_Test".as_ptr().cast())` → handle `h1 != 0`, `GetLastError() == 0`.
- Panggil ulang `k32_create_file_mapping_w` dengan nama case-insensitive `"global\\zfbtex_test"` dan ukuran `0` → handle `h2 != 0`, `GetLastError() == 183` (`ERROR_ALREADY_EXISTS`).
- Panggil `k32_open_file_mapping_a(0x0002, 0, c"Local\\ZfbTex_Test".as_ptr().cast())` → handle `h3 != 0`.
- Petakan `v1 = k32_map_view_of_file(h1, 0x0002, 0, 0, 4096)` dan `v3 = k32_map_view_of_file(h3, 0x0004, 0, 0, 4096)`; tulis `[0xDE, 0xAD, 0xBE, 0xEF]` di `v1` lalu pastikan `v3` langsung membaca `[0xDE, 0xAD, 0xBE, 0xEF]`.
- Panggil `k32_open_file_mapping_w` dengan nama yang tidak ada → `0` dan `GetLastError() == 2` (`ERROR_FILE_NOT_FOUND`).
- Uji mapping anonim (`lpName == null`, `size == 4096`): pastikan `FileMappingRecord` memiliki `fd.is_some()` (`memfd`) dan dapat dipetakan serta dibaca/ditulis.
- Unmap, tutup semua handle, dan bersihkan direktori sementara.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p linux-host kernel32_named_and_anonymous_file_mapping_share_memory_across_handles`
Expected: FAIL (compile error atau stub `OpenFileMapping*` mengembalikan `0`).

- [ ] **Step 3: Implement named shm & anonymous memfd in `kernel32_wave3a.rs` and wire `OpenFileMappingA/W`**

- Implementasikan helper `create_file_mapping_inner(file_handle, size, name_utf8: Option<&str>) -> u64`:
  - Jika `file_handle == INVALID_HANDLE_VALUE || file_handle == 0`:
    - Jika `name_utf8` non-empty: buat direktori `shm/`, buka `<ipc>/shm/s_<16hex>` dengan `O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC`; jika `EEXIST`, buka ulang tanpa `O_EXCL` dan set `LastError = 183` (`ERROR_ALREADY_EXISTS`), lalu jika `size == 0` baca `sys_fstat_size`; jika baru dan `size > 0`, `sys_ftruncate(fd, size)`.
    - Jika `name_utf8` kosong/null: `sys_memfd_create(b"win64-shm\0", MFD_CLOEXEC)` + `sys_ftruncate(fd, size)` (wajib `size > 0`).
  - Simpan `fd: Some(fd)` di `FileMappingRecord` sehingga `k32_map_view_of_file` otomatis memetakan dengan `MAP_SHARED`.
- Implementasikan `k32_open_file_mapping_w` & `k32_open_file_mapping_a`; hapus stub `stub_open_file_mapping_w` di `kernel32_wave3a_stubs.rs` dan `os5b_kernel32_036` di `cef_os_wave5b.rs` lalu arahkan resolver keduanya ke handler nyata.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linux-host kernel32_named_and_anonymous_file_mapping`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/kernel32_wave3a.rs crates/linux-host/src/kernel32_wave3a_stubs.rs crates/linux-host/src/cef_os_wave5b.rs
git commit -m "feat(linux-host): implement cross-process named CreateFileMapping/OpenFileMapping and memfd anonymous sections"
```

---

### Task 3: Real Cross-Process Named Pipes (`\\.\pipe\*`) via `AF_UNIX` + `cancel_eventfd` + `io_done_event`

**Files:**
- Modify: `crates/linux-host/src/cef_os_wave5b.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/os_wave5a.rs`
- Modify: `crates/linux-host/src/kernel32_wave3a_stubs.rs`

**Interfaces:**
- Consumes: `NamedPipeId`, `HandleEntry::NamedPipe`, `ipc_namespace::{active_ipc_root, ensure_ipc_subdirs, format_pipe_filename, bind_unix_socket_in_dir, connect_unix_socket_in_dir, unlink_in_dir}`, `sys_eventfd2`, `sys_poll`, `sys_socket`, `sys_listen`, `sys_accept4`, `sys_recvfrom`, `sys_sendto` dari Task 1.
- Produces:
  - `pub(crate) fn open_named_pipe_client(win_path: &str, overlapped: bool) -> Option<u64>` (dipanggil oleh `win64_create_file_a`/`win64_create_file_w` saat path berawalan `\\.\pipe\` atau `//./pipe/`).
  - `pub(crate) fn read_named_pipe(id: NamedPipeId, buf: *mut u8, len: u32, read_out: *mut u32, overlapped: *mut OverlappedLayout) -> i32`
  - `pub(crate) fn write_named_pipe(id: NamedPipeId, buf: *const u8, len: u32, written_out: *mut u32, overlapped: *mut OverlappedLayout) -> i32`
  - `pub(crate) fn waitable_event_for_named_pipe(id: NamedPipeId) -> Option<NtSyncObjectId>` (dipakai `resolve_waitable_ntsync`).
  - `pub(crate) fn release_named_pipe(id: NamedPipeId)` (dipakai `win64_close_handle` saat menutup `HandleEntry::NamedPipe(id)`).
  - `pub(crate) extern "win64" fn k32_wait_named_pipe_w(name: *const u16, timeout_ms: u32) -> i32`
  - `pub(crate) extern "win64" fn k32_peek_named_pipe(...) -> i32`
  - `pub(crate) extern "win64" fn k32_set_named_pipe_handle_state(...) -> i32`

- [ ] **Step 1: Write the failing tests**

Di `crates/linux-host/src/cef_os_wave5b.rs`:
1. Ganti test workaround lama `cef_os_wave5b_named_pipe_timeout_returns_true_and_io_reports_broken_pipe` dengan test baru `cef_os_wave5b_named_pipe_real_unix_socket_io_peek_wait_and_cancel`:
   - Setel `set_active_ipc_root` ke direktori sementara unik di `/tmp/win64_pipe_test_...`.
   - **Blocking + Cancel:** buat server `CreateNamedPipeA(r"\\.\pipe\cancel-test", ...)`, jalankan `ConnectNamedPipe(h, NULL)` di thread worker, pastikan thread tetap memblokir >80 ms (tidak timeout palsu), lalu tutup `CloseHandle(h)` → worker langsung bangun dengan hasil `0` dan `GetLastError() == 995` (`ERROR_OPERATION_ABORTED`).
   - **Client ↔ Server nyata + `WaitNamedPipeW` + `PeekNamedPipe` + `ERROR_BROKEN_PIPE`:**
     - Buat server `CreateNamedPipeA(r"\\.\pipe\tai-roundtrip", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, ...)`.
     - Panggil `WaitNamedPipeW(L"\\\\.\\pipe\\tai-roundtrip", 500)` → `1` (ready); panggil untuk pipe tak ada → `0`.
     - Thread client memanggil `win64_create_file_a` pada `\\.\pipe\tai-roundtrip` → handle valid (`GetFileType == 3`).
     - Thread server memanggil `ConnectNamedPipe` → sukses (`1` atau `0` + `ERROR_PIPE_CONNECTED`).
     - Client menulis `b"hello-pipe"` lewat `WriteFile`; server memanggil `PeekNamedPipe` → `total_bytes_avail == 10` (tanpa mengonsumsi), lalu `ReadFile` → membaca tepat `b"hello-pipe"`.
     - Server membalas `b"pong"` lewat `WriteFile`; client membaca tepat `b"pong"`.
     - Client menutup handle (`CloseHandle`); `ReadFile` berikutnya di server gagal (`0`) dengan `GetLastError() == 109` (`ERROR_BROKEN_PIPE`).
     - Uji juga `SetNamedPipeHandleState` mengembalikan `1` untuk handle pipe valid dan `0` untuk handle tidak valid.
   - **Message mode (`PIPE_TYPE_MESSAGE = 4`, `SOCK_SEQPACKET`):** kirim 2 paket terpisah `b"m1"`, `b"m2"` dan verifikasi batas pesan terjaga pada 2 kali `ReadFile`.
   - **`OVERLAPPED` async `ConnectNamedPipe`:** kembalikan `0` + `ERROR_IO_PENDING`, lalu begitu client terhubung, `overlapped.h_event` dan `WaitForSingleObject(h_server, 500)` keduanya ter-signal (`WAIT_OBJECT_0`).

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p linux-host cef_os_wave5b_named_pipe`
Expected: FAIL (compile error / koneksi client gagal karena pipe masih stub).

- [ ] **Step 3: Implement real `AF_UNIX` Named Pipes across `cef_os_wave5b.rs`, `win64_api.rs`, `os_wave5a.rs`, `kernel32_wave3a_stubs.rs`**

- Ganti `NamedPipeRecord` agar menyimpan `id: NamedPipeId`, `listener_fd: Option<FileDescriptor>`, `connected_fd: FutexLock<Option<FileDescriptor>>`, `cancel_eventfd: FileDescriptor`, `io_done_event: NtSyncObjectId`, `owner_device_fd: i32`, `is_message_mode: bool`, `is_overlapped: bool`, `pipe_dir_nul` + `pipe_file_nul` (untuk `unlink_in_dir` saat server ditutup), `closed: AtomicBool`.
- Daftarkan pipe di `HandleTable` sebagai `HandleEntry::NamedPipe(NamedPipeId(id))` (hapus `NAMED_PIPE_HANDLE_TAG` dan `is_named_pipe_handle` / `close_named_pipe_handle` lama).
- Perbarui `win64_create_file_a`/`win64_create_file_w` agar mencegat awalan `\\.\pipe\` / `//./pipe/` ke `open_named_pipe_client`; `win64_read_file`, `win64_write_file`, `win64_get_file_type` (`FILE_TYPE_PIPE = 3`), `win64_close_handle`, dan `resolve_waitable_ntsync` untuk `HandleEntry::NamedPipe(id)`.
- Gunakan `MSG_NOSIGNAL` pada seluruh `sys_sendto` agar peer yang menutup pipe tidak pernah membunuh proses dengan `SIGPIPE`.
- Arahkan `WaitNamedPipeW` (`os_wave5a.rs`), `PeekNamedPipe` (`kernel32_wave3a_stubs.rs`), dan `SetNamedPipeHandleState` (`cef_os_wave5b.rs`) ke handler nyata dan hapus stub lamanya agar nol `dead_code`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p linux-host cef_os_wave5b`
Expected: PASS (seluruh test `cef_os_wave5b` termasuk pipe real client/server, message mode, `OVERLAPPED`, dan cancellation).

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/cef_os_wave5b.rs crates/linux-host/src/win64_api.rs crates/linux-host/src/os_wave5a.rs crates/linux-host/src/kernel32_wave3a_stubs.rs
git commit -m "feat(linux-host): implement cross-process AF_UNIX Named Pipes with cancel_eventfd and OVERLAPPED support"
```

---

### Task 4: Child CLI Guest Forwarding (`--`, `WIN64_GUEST_CMDLINE_UTF8`, `WIN64_IPC_ROOT`) & Verifikasi End-to-End

**Files:**
- Modify: `crates/linux-host/src/image_loader.rs`
- Modify: `crates/linux-host/src/kernel32_wave3a.rs`
- Modify: `crates/executable-runner/src/cli.rs`
- Modify: `crates/executable-runner/src/main.rs`
- Modify: `crates/wayland-runner/src/main.rs`
- Modify: `crates/wayland-runner/src/posix_spawner.rs`

**Interfaces:**
- Consumes: `ipc_namespace::set_active_ipc_root`, `CreateNamedPipe*`, `CreateFileMapping*`, `OpenFileMapping*` dari Task 1–3.
- Produces:
  - Field baru di `RunnerOptions<'a>`:
    - `pub guest_command_line: Option<&'a str>`
    - `pub ipc_root_dir: Option<&'a [u8]>`
  - `set_initial_command_line_raw(full_cmdline: &str)` di `kernel32_wave3a.rs`.
  - CLI `run [flag-runner...] [--] <exe> [guest-args...]` di `executable-runner` dan `wayland-runner`.
  - `PosixProcessSpawner::spawn_child` meluncurkan child `.exe` dengan argumen CLI penuh (`WIN64_GUEST_CMDLINE_UTF8`), `WIN64_IPC_ROOT`, dan `-- <exe_host_path>`.

- [ ] **Step 1: Write the failing tests**

1. Di `crates/executable-runner/src/cli.rs`: tambah test `cli_parses_double_dash_and_guest_arguments_without_consuming_guest_flags` (memastikan `win64-runner run --prefix=/tmp/p -- app.exe --type=renderer --flag "with space"` menyimpan `path_nul = b"app.exe\0"` dan `guest_args = ["--type=renderer", "--flag", "with space"]`).
2. Di `crates/wayland-runner/src/posix_spawner.rs`: ganti test penolakan lama dengan `posix_process_spawner_forwards_pe_child_command_line_and_ipc_root` yang membangun command spawn child `.exe` dengan `command_line_utf8 = "\"D:\\Plugins\\ZFGameBrowser.exe\" --channel=\"zfb_proxyChannel-1\" --no-sandbox"` dan memverifikasi:
   - `spawn_child` **tidak lagi menolak** `tokens.len() > 1`.
   - Helper `build_pe_child_launch_spec(...)` menghasilkan argumen `--` sebelum `<exe_host_path>` serta mengisi env `WIN64_GUEST_CMDLINE_UTF8` secara bit-exact dan `WIN64_IPC_ROOT`.
3. Di `crates/wayland-runner/src/main.rs`: tambah test `runner_cli_splits_runner_flags_and_guest_args_after_exe_or_double_dash` dan `resolve_ipc_root_uses_prefix_or_temp_dir_never_exe_parent`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p executable-runner cli_parses_double_dash && cargo test -p wayland-runner posix_process_spawner_forwards_pe_child`
Expected: FAIL (compile error / perilaku lama masih menolak argumen guest).

- [ ] **Step 3: Implement guest CLI forwarding & IPC root propagation**

- `crates/linux-host/src/kernel32_wave3a.rs`: tambah `set_initial_command_line_raw(full_cmdline: &str)` (mempertahankan string persis seperti dikirim untuk `GetCommandLineA/W`).
- `crates/linux-host/src/image_loader.rs`: tambah `guest_command_line: Option<&'a str>` & `ipc_root_dir: Option<&'a [u8]>` di `RunnerOptions`; panggil `ipc_namespace::set_active_ipc_root(...)` sebelum eksekusi dan panggil `set_initial_command_line_raw` bila `guest_command_line` disetel.
- `crates/executable-runner/src/cli.rs` & `main.rs`: dukung `--` dan argumen guest setelah `<exe>`, rakit baris perintah Windows ter-quote untuk `RunnerOptions.guest_command_line`.
- `crates/wayland-runner/src/main.rs`:
  - Perluas parser `run` untuk menerima `[flag-runner...] [--] <exe> [guest-args...]`.
  - Tentukan `ipc_root`: bila `WIN64_IPC_ROOT` sudah disetel (child), gunakan langsung; else bila `ThinPrefix`, pakai `<prefix>/.runtime-ipc`; else (`FlatLegacy`) pakai `$XDG_RUNTIME_DIR/win64-ipc-<pid>` (atau `/tmp/win64-ipc-<uid>-<pid>`) dengan cleanup guard saat proses akar keluar.
  - Simpan `ipc_root` di `posix_spawner::set_ipc_root(...)` dan teruskan `WIN64_GUEST_CMDLINE_UTF8` (jika ada) atau baris perintah rekonstruksi ke `RunnerOptions.guest_command_line`.
- `crates/wayland-runner/src/posix_spawner.rs`: perbarui `spawn_child` memakai helper teruji `build_pe_child_launch_spec(...)` untuk meluncurkan `/proc/self/exe run [forwarded_flags...] -- <exe_str>` dengan env `WIN64_GUEST_CMDLINE_UTF8` dan `WIN64_IPC_ROOT`.

- [ ] **Step 4: Run full workspace verification gates (tests, clippy, release build, Miri, static check)**

Run:
```bash
cargo +nightly miri test -p portable-executable -p windows-runtime \
  && cargo test --workspace \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo build --release --workspace \
  && readelf -d target/release/win64-runner
```
Expected: Miri 100% PASS, seluruh workspace test PASS, 0 clippy warnings, build release sukses, `win64-runner` 100% statis (nol `NEEDED`).

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/image_loader.rs crates/linux-host/src/kernel32_wave3a.rs crates/executable-runner/ crates/wayland-runner/src/main.rs crates/wayland-runner/src/posix_spawner.rs
git commit -m "feat(runner): forward guest CLI arguments and IPC root across CreateProcessW child executables"
```

- [ ] **Step 6: Live diagnostic smoke check (`ZFProxyWeb.dll` ↔ `ZFGameBrowser.exe`)**

Jalankan `StarRail.exe` sementara di `/tmp/hsr_wave_a_check` hingga masuk layar login + memicu `ZFGameBrowser.exe`, periksa log apakah `ZFWeb: Failed to start child process ... Error: 2` sudah hilang dan `ZFGameBrowser.exe` berhasil mulai berjalan (serta catat temuan konkret pertama untuk masukan Wave B), lalu hentikan proses dan hapus `/tmp/hsr_wave_a_check*`.
