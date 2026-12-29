# Chromium Split-Plane IPC — Wave B Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Mengaktifkan pewarisan handle nyata lintas `exec` (dengan satu instance `/dev/ntsync` bersama), `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, peer-to-peer `DuplicateHandle` via `SCM_RIGHTS`, dan `JobObject` (`KILL_ON_JOB_CLOSE`) sehingga proses induk dan seluruh pohon subprocess Chromium/CEF dapat berbagi `HANDLE` Win32 identik (`--mojo-platform-channel-handle=<N>`), shared memory anonim (`memfd`), dan objek sinkronisasi `/dev/ntsync`.

**Architecture:** Tambahkan metadata `inheritable`, `insert_at`, `JobObjectId`, `HandleEntry::JobObject`, dan `HandleEntry::RemoteProcess` di `windows-runtime`; tambahkan raw syscall `fcntl`/`sendmsg`/`recvmsg`/`kill` + modul `ipc_handle_passing.rs` & `job_object.rs` di `linux-host`; perluas `CreateProcessW`, `OpenProcess`, `DuplicateHandle`, dan `ProcThreadAttributeList`; lalu aktifkan pewarisan fd `pre_exec` serta thread listener `<ipc>/proc/<pid>.sock` di `wayland-runner`.

**Tech Stack:** Rust `#![no_std]` (`windows-runtime`, `linux-host`, `executable-runner`), Rust `std` (`wayland-runner`), Linux syscalls (`fcntl`, `sendmsg`/`recvmsg` + `SCM_RIGHTS`, `SO_PEERCRED`, `kill`, `AF_UNIX`/`SOCK_SEQPACKET`), `/dev/ntsync`.

**Spec:** `docs/superpowers/specs/2026-12-29-chromium-ipc-split-plane-design.md`

## Global Constraints

- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) tetap 100% `#![no_std]` tanpa `std` maupun `libc`; `portable-executable` dan `windows-runtime` wajib lulus `cargo +nightly miri test`.
- Nol dependensi baru di `Cargo.toml`; nol hardcode nama game atau shim plugin; jangan sentuh repo `dolphin-proton`.
- Header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`; nol kata `dolphin`/`shadow` di luar header baris 1.
- Nol `#[allow(...)]`, nol `#![allow(...)]`, `dead_code = "deny"`, nol `.unwrap()`/`.expect()` di kode produksi maupun test (gunakan `match` / `let ... else { panic!(...) }`).
- Disiplin Tipe Data & ABI: newtype `#[repr(transparent)]`, struct `#[repr(C)]` fixed-width dengan compile-time `size_of` / `offset_of!` assert, aritmetika aman (`checked_*`/`TryFrom`), strict provenance, komentar Linux kernel-doc + `// SAFETY:`.
- Full multi-process IPC (pewarisan `pre_exec`, `WIN64_NTSYNC_DEVICE_FD`, `<ipc>/proc/<pid>.sock`) hanya pada `wayland-runner`; `executable-runner` tetap statis `#![no_std]`.
- Setiap task mengikuti TDD ketat (RED → verify RED → GREEN → verify GREEN → commit) dan lulus `cargo test --workspace` serta `cargo clippy --workspace --all-targets -- -D warnings`.

## Review Focus

1. **Tabrakan nomor fd saat `pre_exec` mewariskan banyak handle + `ntsync_device_fd`:** Bila proses induk menyerahkan fd `[3, 5, 10]` dan target pemetaan mulai dari `10`, algoritma remapping di `pre_exec` wajib bebas saling timpa (alokasikan rentang tujuan bebas bentrok via `F_DUPFD`) dan menghapus `FD_CLOEXEC` hanya pada fd terpilih (diuji di Task 2).
2. **`HandleTable::insert_at` menimpa slot aktif atau generasi tidak cocok:** Saat child melakukan `insert_at(Handle(val), entry, true)`, bila slot sudah dipakai handle lain wajib mengembalikan `false` tanpa merusak entri lama, dan bila `generation` > 0 wajib tetap dapat diambil oleh `table.get(Handle(val))` (diuji di Task 1).
3. **Verifikasi `SO_PEERCRED` & batas ukuran `SCM_RIGHTS` pada `<ipc>/proc/<pid>.sock`:** Koneksi dari payload salah ukuran, opcode tak dikenal, atau kelebihan fd wajib ditolak dan seluruh fd `SCM_RIGHTS` tak terpakai wajib segera di-`sys_close` agar nol kebocoran fd (diuji di Task 3).
4. **`DuplicateHandle` dengan `DUPLICATE_CLOSE_SOURCE` lintas-proses & `remote_a → remote_b`:** `PullHandle` dari peer dengan `close_source=true` wajib menutup handle sumber di peer dan mengembalikan `0` pada `PullHandle` kedua untuk handle yang sama; `PushHandle` ke PID mati wajib mengembalikan error tanpa crash/SIGPIPE (diuji di Task 3).
5. **`JobObject` dengan `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` saat `ExitProcess` maupun `CloseHandle`:** Menutup handle job (atau proses induk memanggil `ExitProcess`) wajib menghentikan seluruh PID anak terdaftar tanpa menyisakan proses zombie, sedangkan job tanpa flag `0x2000` membiarkan proses anak tetap hidup (diuji di Task 4).

---

### Task 1: `HandleTable` Inheritance & `insert_at`, `JobObjectId`, `RemoteProcess`, & Raw Syscalls IPC

**Files:**
- Modify: `crates/windows-runtime/src/nt_types.rs`
- Modify: `crates/windows-runtime/src/handle_table.rs`
- Modify: `crates/windows-runtime/src/lib.rs`
- Modify: `crates/linux-host/src/syscall.rs`
- Modify: `crates/linux-host/src/ntsync_device.rs`
- Modify: `crates/linux-host/src/win64_api.rs`

**Interfaces:**
- Consumes: `Handle`, `ProcessId`, `FileDescriptor`, `Errno` yang sudah ada.
- Produces:
  - `#[repr(transparent)] pub struct JobObjectId(pub u32)` (`size_of == 4`) di `windows-runtime`.
  - `HandleEntry::JobObject(JobObjectId)` dan `HandleEntry::RemoteProcess(ProcessId)` di `windows-runtime::handle_table`.
  - Method baru pada `HandleTable`:
    - `pub fn insert_with_inherit(&mut self, entry: HandleEntry, inheritable: bool) -> Option<Handle>`
    - `pub fn insert_at(&mut self, handle: Handle, entry: HandleEntry, inheritable: bool) -> bool`
    - `pub fn is_inheritable(&self, handle: Handle) -> Option<bool>`
    - `pub fn set_inheritable(&mut self, handle: Handle, inheritable: bool) -> bool`
    - `pub fn collect_inheritable(&self) -> SmallVec<[(Handle, HandleEntry); 32]>`
  - `LinuxNtSyncDevice::from_inherited_fd(fd: FileDescriptor) -> Self` di `linux-host::ntsync_device`.
  - Syscall & layout baru di `linux-host::syscall`:
    - Konstanta: `F_GETFD`, `F_SETFD`, `F_DUPFD`, `F_DUPFD_CLOEXEC`, `FD_CLOEXEC`, `SOL_SOCKET`, `SO_PEERCRED`, `SCM_RIGHTS`, `SIGTERM`, `SIGKILL`.
    - Struct ABI `#[repr(C)]` + `size_of`/`offset_of!` assert: `IoVecLayout`, `MsgHdrLayout`, `CMsgHdrLayout`, `UCredLayout`.
    - Fungsi: `sys_fcntl(fd, cmd, arg) -> Result<i32, Errno>`, `sys_sendmsg(fd, msg, flags) -> Result<usize, Errno>`, `sys_recvmsg(fd, msg, flags) -> Result<usize, Errno>`, `sys_kill(pid, sig) -> Result<(), Errno>`, `sys_getsockopt_peercred(fd) -> Result<UCredLayout, Errno>`.

- [ ] **Step 1: Write the failing tests**

1. Di `crates/windows-runtime/src/handle_table.rs`, tambah test `handle_table_inheritance_flags_and_insert_at_preserve_handle_values`:
   - `insert_with_inherit(HandleEntry::NtSyncEvent(NtSyncObjectId(1)), true)` → `is_inheritable == Some(true)`.
   - `set_inheritable(h, false)` → `is_inheritable == Some(false)`.
   - `insert_with_inherit(HandleEntry::JobObject(JobObjectId(2)), false)` dan `HandleEntry::RemoteProcess(ProcessId(1234))` → `get`/`remove` normal.
   - `insert_at(Handle((3u64 << 16) | ((10u64 + 1) * 4)), entry, true)` pada tabel baru → `true`, `get` mengembalikan `Some(entry)` dengan generasi `3`, `is_inheritable == Some(true)`.
   - `insert_at` kedua ke handle yang sama → `false` tanpa menimpa entri lama; `insert_at` ke handle unaligned (`Handle(5)`) atau `Handle(0)` → `false`.
   - `collect_inheritable` hanya mengembalikan entri dengan `inheritable == true`.
2. Di `crates/linux-host/src/syscall.rs`, tambah test `syscall_fcntl_sendmsg_recvmsg_scm_rights_and_peercred_round_trip`:
   - Buat socket `AF_UNIX` `SOCK_SEQPACKET` client/server lokal (via `ipc_namespace`), verifikasi `sys_getsockopt_peercred` mengembalikan `uid == expected_uid` dan `pid == sys_getpid()`.
   - Kirim `memfd_create` lewat `sys_sendmsg` (`SCM_RIGHTS` dalam `CMsgHdrLayout`), terima lewat `sys_recvmsg`, pastikan fd baru berbeda nomor tetapi membaca byte yang sama.
   - Verifikasi `sys_fcntl(fd, F_GETFD, 0)` dan `sys_fcntl(fd, F_SETFD, 0)` membersihkan `FD_CLOEXEC`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p windows-runtime handle_table_inheritance && cargo test -p linux-host syscall_fcntl_sendmsg`
Expected: FAIL (compile error karena `JobObjectId`, `HandleEntry::JobObject`, `RemoteProcess`, `insert_at`, dan syscall baru belum ada).

- [ ] **Step 3: Implement `JobObjectId`, `HandleTable` inheritance, `from_inherited_fd`, and raw syscalls**

- Perbarui `nt_types.rs`, `handle_table.rs`, `lib.rs` di `windows-runtime` (`Slot` menyimpan `inheritable: bool`; `insert` memanggil `insert_with_inherit(entry, false)`).
- Perbarui exhaustive `match HandleEntry` di `crates/linux-host/src/win64_api.rs` dengan lengan awal untuk `JobObject` dan `RemoteProcess` (dipenuhi di Task 3 & 4).
- Tambah `LinuxNtSyncDevice::from_inherited_fd(fd)` di `ntsync_device.rs`.
- Tambah konstanta, struct ABI (`IoVecLayout`, `MsgHdrLayout`, `CMsgHdrLayout`, `UCredLayout`), serta `sys_fcntl`, `sys_sendmsg`, `sys_recvmsg`, `sys_kill`, `sys_getsockopt_peercred` di `syscall.rs` (x86-64: `SYS_SENDMSG = 46`, `SYS_RECVMSG = 47`, `SYS_KILL = 62`, `SYS_FCNTL = 72`, `SOL_SOCKET = 1`, `SO_PEERCRED = 17`, `SCM_RIGHTS = 1`, `F_DUPFD = 0`, `F_GETFD = 1`, `F_SETFD = 2`, `FD_CLOEXEC = 1`, `F_DUPFD_CLOEXEC = 1030`, `SIGTERM = 15`, `SIGKILL = 9`).

- [ ] **Step 4: Run tests and Miri to verify they pass**

Run:
```bash
cargo +nightly miri test -p portable-executable -p windows-runtime && cargo test -p linux-host syscall_fcntl_sendmsg
```
Expected: Miri 100% PASS (termasuk test `handle_table_inheritance`), `syscall_fcntl_sendmsg` PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/ crates/linux-host/src/syscall.rs crates/linux-host/src/ntsync_device.rs crates/linux-host/src/win64_api.rs
git commit -m "feat(ipc): add HandleTable inheritance/insert_at, JobObjectId, RemoteProcess, and SCM_RIGHTS syscalls"
```

---

### Task 2: `ProcThreadAttributeList`, `bInheritHandles`, & `WIN64_NTSYNC_DEVICE_FD` Inheritance

**Files:**
- Create: `crates/linux-host/src/ipc_handle_passing.rs`
- Modify: `crates/linux-host/src/lib.rs`
- Modify: `crates/linux-host/src/os_wave5a.rs`
- Modify: `crates/linux-host/src/process_manager.rs`
- Modify: `crates/linux-host/src/kernel32_wave3a.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/cef_os_wave5b.rs`
- Modify: `crates/linux-host/src/image_loader.rs`
- Modify: `crates/wayland-runner/src/posix_spawner.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `HandleTable::{insert_with_inherit, insert_at, is_inheritable, set_inheritable, collect_inheritable}`, `LinuxNtSyncDevice::from_inherited_fd`, `sys_fcntl` dari Task 1.
- Produces:
  - Modul `pub mod ipc_handle_passing;` di `linux-host`:
    - `pub enum InheritedHandleKind { File = 1, NamedPipe = 2, FileMapping = 3, NtSyncEvent = 4, NtSyncMutex = 5, NtSyncSemaphore = 6 }`
    - `pub struct InheritedHandleSpec { pub win32_handle: u64, pub kind: InheritedHandleKind, pub fd: FileDescriptor, pub meta: u64 }`
    - `pub fn serialize_inherited_handles(specs: &[InheritedHandleSpec]) -> alloc::string::String`
    - `pub fn parse_inherited_handles(raw: &str) -> SmallVec<[InheritedHandleSpec; 16]>`
    - `pub fn plan_pre_exec_fd_remap(ntsync_fd: FileDescriptor, specs: &[InheritedHandleSpec]) -> (i32, SmallVec<[InheritedHandleSpec; 16]>)` (menjamin tidak ada nomor fd sumber/tujuan bertabrakan)
  - `StartupInfoExWLayout` (`size_of == 112`, `PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x0002_0002`, `EXTENDED_STARTUPINFO_PRESENT = 0x0008_0000`) dan implementasi nyata `InitializeProcThreadAttributeList`, `UpdateProcThreadAttribute`, `DeleteProcThreadAttributeList`, `read_handle_list_from_attr_list(ptr: u64) -> Option<SmallVec<[u64; 16]>>`.
  - Field baru pada `ProcessSpawnRequest<'a>`:
    - `pub ntsync_device_fd: Option<FileDescriptor>`
    - `pub inherited_handles: &'a [InheritedHandleSpec]`
  - Field baru pada `RunnerOptions<'a>`:
    - `pub inherited_ntsync_fd: Option<FileDescriptor>`
    - `pub inherited_handles: &'a [InheritedHandleSpec]`
  - `register_inherited_file_mapping(fd: FileDescriptor, size: usize) -> u32` di `kernel32_wave3a.rs`.
  - `register_inherited_named_pipe(fd: FileDescriptor, is_message_mode: bool, owner_device_fd: i32) -> Option<NamedPipeId>` di `cef_os_wave5b.rs`.
  - `k32_set_handle_information` nyata (`HANDLE_FLAG_INHERIT = 1`).

- [ ] **Step 1: Write the failing tests**

1. Di `crates/linux-host/src/ipc_handle_passing.rs`, tambah test `ipc_handle_passing_round_trips_specs_and_avoids_fd_collisions`:
   - Serialize → parse 4 `InheritedHandleSpec` (`FileMapping`, `NtSyncEvent`, `NamedPipe`, `File`) → bit-exact identik; input rusak diabaikan tanpa panic.
   - Uji `plan_pre_exec_fd_remap` dengan `ntsync_fd = 3` dan specs memakai fd `[5, 10, 11, 12]` → seluruh fd target `>= 10`, unik, dan tidak saling menimpa.
2. Di `crates/linux-host/src/os_wave5a.rs`, tambah test `proc_thread_attribute_list_stores_explicit_handle_list`:
   - `InitializeProcThreadAttributeList(null, 1, 0, &mut size)` → `0`, `GetLastError() == 122`, `size > 0`.
   - Alokasi buffer `size`, init → `1`, `UpdateProcThreadAttribute(buf, 0, 0x0002_0002, handles.as_ptr(), len*8, null, null)` → `1`.
   - `read_handle_list_from_attr_list(buf)` mengembalikan tepat daftar handle yang disimpan; `DeleteProcThreadAttributeList` membersihkan bersih.
3. Di `crates/linux-host/src/kernel32_wave3a.rs`, tambah test `kernel32_set_handle_information_and_create_process_handle_list_collects_exact_specs`:
   - Buat `h_ev1` (inheritable via `SECURITY_ATTRIBUTES { bInheritHandle: 1 }`), `h_ev2` (non-inheritable), dan `h_shm` anonim (`memfd`, lalu `SetHandleInformation(h_shm, 1, 1)`).
   - Pastikan `collect_inheritable_specs` menyertakan `h_ev1` & `h_shm` tetapi tidak `h_ev2`; dengan `HANDLE_LIST = [h_ev1]` hanya `h_ev1` yang terpilih.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linux-host ipc_handle_passing && cargo test -p linux-host proc_thread_attribute_list && cargo test -p linux-host kernel32_set_handle_information`
Expected: FAIL (compile error karena `ipc_handle_passing` dan handler nyata `ProcThreadAttributeList` belum ada).

- [ ] **Step 3: Implement handle serialization, `ProcThreadAttributeList`, `CreateProcessW` collection, and `wayland-runner` `pre_exec` inheritance**

- Buat `crates/linux-host/src/ipc_handle_passing.rs` (hanya fungsi & tipe pewarisan pada Task 2; bagian `SCM_RIGHTS` ditambahkan pada Task 3 agar nol `dead_code`).
- Implementasikan `InitializeProcThreadAttributeList`, `UpdateProcThreadAttribute`, `DeleteProcThreadAttributeList`, dan `read_handle_list_from_attr_list` di `os_wave5a.rs` memakai header `#[repr(C)]` fixed-width yang disimpan langsung di buffer pemanggil (dan hapus stub `k32_stub_init_proc_attr_list` & `k32_stub_update_proc_attr`).
- Terapkan `SECURITY_ATTRIBUTES.bInheritHandle` pada `CreatePipe`, `CreateFile*`, `CreateNamedPipe*`, `CreateEvent*`, `CreateMutex*`, `CreateSemaphore*`, `CreateFileMapping*`, serta implementasikan `k32_set_handle_information` nyata.
- Perluas `ProcessSpawnRequest` (`ntsync_device_fd`, `inherited_handles`) dan `k32_create_process_w` (`b_inherit_handles != 0`, `EXTENDED_STARTUPINFO_PRESENT`, `StartupInfoExWLayout`).
- Perluas `RunnerOptions` (`inherited_ntsync_fd`, `inherited_handles`) dan `image_loader.rs`: gunakan `LinuxNtSyncDevice::from_inherited_fd` bila disetel, lalu masukkan setiap `InheritedHandleSpec` via `HandleTable::insert_at` (untuk `FileMapping`, `NamedPipe`, `File`, `NtSync*`).
- Di `wayland-runner/src/posix_spawner.rs`, gunakan `std::os::unix::process::CommandExt::pre_exec` (async-signal-safe, raw `sys_fcntl`) untuk menggandakan `ntsync_device_fd` dan setiap fd warisan ke rentang bersih tanpa `FD_CLOEXEC` (tanpa tabrakan!), lalu set env `WIN64_NTSYNC_DEVICE_FD` dan `WIN64_INHERITED_HANDLES`.
- Di `wayland-runner/src/main.rs`, baca `WIN64_NTSYNC_DEVICE_FD` dan `WIN64_INHERITED_HANDLES` saat boot dan teruskan ke `RunnerOptions`.

- [ ] **Step 4: Run tests to verify they pass**

Run:
```bash
cargo test -p linux-host ipc_handle_passing && cargo test -p linux-host proc_thread_attribute_list && cargo test -p linux-host kernel32_set_handle_information && cargo test -p wayland-runner posix_process_spawner
```
Expected: seluruh test PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/ipc_handle_passing.rs crates/linux-host/src/lib.rs crates/linux-host/src/os_wave5a.rs crates/linux-host/src/process_manager.rs crates/linux-host/src/kernel32_wave3a.rs crates/linux-host/src/win64_api.rs crates/linux-host/src/cef_os_wave5b.rs crates/linux-host/src/image_loader.rs crates/wayland-runner/src/posix_spawner.rs crates/wayland-runner/src/main.rs
git commit -m "feat(ipc): implement bInheritHandles, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, and shared /dev/ntsync fd inheritance"
```

---

### Task 3: Peer-to-Peer `DuplicateHandle` via `<ipc>/proc/<pid>.sock` (`SCM_RIGHTS`) & `OpenProcess`

**Files:**
- Modify: `crates/linux-host/src/ipc_handle_passing.rs`
- Modify: `crates/linux-host/src/kernel32_wave3a.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Create: `crates/wayland-runner/src/ipc_peer_server.rs`
- Modify: `crates/wayland-runner/src/main.rs`

**Interfaces:**
- Consumes: `HandleEntry::RemoteProcess(ProcessId)`, `sys_sendmsg`, `sys_recvmsg`, `sys_getsockopt_peercred`, `ipc_namespace::{active_ipc_root, ensure_ipc_subdirs, bind_unix_socket_in_dir, connect_unix_socket_in_dir, unlink_if_inode_matches}` dari Task 1–2.
- Produces:
  - Protokol fixed-width `#[repr(C)]` di `ipc_handle_passing.rs`:
    - `IpcDupOpcode`: `PushHandle = 1`, `PullHandle = 2`
    - `IpcDupRequest` (`size_of == 32`): `opcode: u32`, `flags: u32`, `win32_handle: u64`, `kind: u32`, `pad: u32`, `meta: u64`
    - `IpcDupResponse` (`size_of == 32`): `status: i32`, `kind: u32`, `win32_handle: u64`, `meta: u64`, `pad: u64`
    - `pub fn push_handle_to_remote(target_pid: u32, kind: InheritedHandleKind, fd: FileDescriptor, meta: u64, inheritable: bool) -> Result<u64, Errno>`
    - `pub fn pull_handle_from_remote(source_pid: u32, source_handle: u64, close_source: bool) -> Result<(InheritedHandleKind, FileDescriptor, u64), Errno>`
    - `pub fn handle_peer_dup_connection(conn_fd: FileDescriptor, expected_uid: u32)`
    - `pub fn format_proc_socket_filename(pid: u32) -> SmallVec<[u8; 32]>` (`<pid>.sock\0`)
  - `k32_open_process` nyata (mendukung PID sendiri, PID child terdaftar, dan peer live `<ipc>/proc/<pid>.sock`) mengembalikan `HandleEntry::RemoteProcess(ProcessId(pid))`.
  - `win64_duplicate_handle` mendukung 4 kasus: `self→self`, `self→remote`, `remote→self`, `remote_a→remote_b` + `DUPLICATE_CLOSE_SOURCE (0x1)` + flag `inheritable`.
  - `wayland-runner/src/ipc_peer_server.rs`: `PeerServerGuard::start(ipc_root: &str, pid: u32) -> Result<PeerServerGuard, String>` (thread listener ringan di `<ipc>/proc/<pid>.sock` + pembersihan inode-checked saat drop & `ExitProcess`).

- [ ] **Step 1: Write the failing tests**

1. Di `crates/linux-host/src/ipc_handle_passing.rs`, tambah test `ipc_peer_dup_pushes_pulls_closes_source_and_rejects_bad_uid_or_payload`:
   - Jalankan handler `handle_peer_dup_connection` di thread server lokal.
   - Uji `PushHandle` membawa `memfd` berisi `b"peer-data"` → terima `target_handle != 0`, pastikan terpasang di `HandleTable` lokal dan byte terbaca sama.
   - Uji `PullHandle` dengan `close_source = true` → terima fd valid membaca `b"peer-data"`; `PullHandle` kedua pada handle yang sama gagal (`status != 0`).
   - Uji koneksi dengan `expected_uid = u32::MAX` (simulasi UID berbeda) dan payload terpotong (<32 byte) → ditolak bersih tanpa kebocoran fd (verifikasi extra fd `SCM_RIGHTS` langsung ditutup).
   - Uji `push_handle_to_remote` ke PID tidak ada (`999_999`) → `Err(...)` tanpa crash/SIGPIPE.
2. Di `crates/linux-host/src/win64_api.rs`, tambah test `win64_duplicate_handle_preserves_inherit_flag_and_supports_remote_process_handle`:
   - `OpenProcess(0, 0, current_pid)` → handle valid; `DuplicateHandle(h_self, h_ev, h_self, &mut h_dup, 0, 1, 0)` → `is_inheritable(h_dup) == Some(true)`.
   - `DuplicateHandle` untuk `HandleEntry::RemoteProcess` pada PID tak ada → mengembalikan `0` dengan `ERROR_INVALID_HANDLE` atau `ERROR_ACCESS_DENIED` (tanpa panic).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p linux-host ipc_peer_dup && cargo test -p linux-host win64_duplicate_handle_preserves`
Expected: FAIL (compile error karena fungsi protokol peer belum ada).

- [ ] **Step 3: Implement `SCM_RIGHTS` peer `DuplicateHandle`, `OpenProcess`, and `ipc_peer_server.rs`**

- Lengkapi `crates/linux-host/src/ipc_handle_passing.rs` dengan `IpcDupOpcode`, `IpcDupRequest`, `IpcDupResponse`, helper `send_dup_packet_with_fd`/`recv_dup_packet_with_fd`, `push_handle_to_remote`, `pull_handle_from_remote`, dan `handle_peer_dup_connection` (validasi `SO_PEERCRED.uid == expected_uid`, tutup fd berlebih bila gagal/tidak dikenal).
- Perbarui `k32_open_process` di `kernel32_wave3a.rs` agar mengembalikan `HandleEntry::RemoteProcess(ProcessId(pid))` untuk PID sendiri, child, atau peer dengan `<ipc>/proc/<pid>.sock`.
- Perbarui `win64_duplicate_handle` di `win64_api.rs` untuk 4 kasus (`self→self`, `self→remote`, `remote→self`, `remote_a→remote_b`), `inheritable`, dan `DUPLICATE_CLOSE_SOURCE`.
- Buat `crates/wayland-runner/src/ipc_peer_server.rs` dan jalankan di `wayland-runner/src/main.rs` setelah `ensure_ipc_subdirs` (daftarkan juga cleanup socket pada exit hook `ExitProcess`).

- [ ] **Step 4: Run tests to verify they pass**

Run:
```bash
cargo test -p linux-host ipc_peer_dup && cargo test -p linux-host win64_duplicate_handle_preserves && cargo test -p wayland-runner ipc_peer_server
```
Expected: seluruh test PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/ipc_handle_passing.rs crates/linux-host/src/kernel32_wave3a.rs crates/linux-host/src/win64_api.rs crates/wayland-runner/src/ipc_peer_server.rs crates/wayland-runner/src/main.rs
git commit -m "feat(ipc): add peer-to-peer DuplicateHandle via SCM_RIGHTS and OpenProcess remote handles"
```

---

### Task 4: `JobObject` (`KILL_ON_JOB_CLOSE`) & Lifecycle Subprocess

**Files:**
- Create: `crates/linux-host/src/job_object.rs`
- Modify: `crates/linux-host/src/lib.rs`
- Modify: `crates/linux-host/src/cef_os_wave5b.rs`
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/kernel32_wave3a.rs`

**Interfaces:**
- Consumes: `JobObjectId`, `HandleEntry::JobObject`, `HandleEntry::ChildProcess`, `HandleEntry::RemoteProcess`, `sys_kill`, `SIGTERM`, `SIGKILL` dari Task 1–3.
- Produces:
  - Modul `pub(crate) mod job_object;` di `linux-host`:
    - `pub(crate) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;`
    - `pub(crate) const JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS: u32 = 9;`
    - `JobObjectBasicLimitInfoLayout` (`size_of == 64`) & `JobObjectExtendedLimitInfoLayout` (`size_of == 144`, `offset_of!(basic_limit_info) == 0`).
    - Handler `extern "win64"`: `k32_create_job_object_w`, `k32_set_information_job_object`, `k32_query_information_job_object`, `k32_assign_process_to_job_object`, `k32_terminate_job_object`, `k32_is_process_in_job`.
    - `pub(crate) fn release_job_object(id: JobObjectId)` (dipanggil `win64_close_handle` di luar `FutexLock`).
    - `pub(crate) fn terminate_kill_on_close_jobs_on_exit()` (dipanggil sebelum `sys_exit_group` di `win64_exit_process` & `k32_exit_process`).

- [ ] **Step 1: Write the failing test**

Di `crates/linux-host/src/job_object.rs`, tambah test `job_object_kill_on_close_terminates_assigned_child_and_preserves_without_flag`:
- Uji `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000`: buat job, set `JobObjectExtendedLimitInformation (9)` dengan `limit_flags = 0x2000`, spawn `/bin/sh -c "sleep 30"`, assign via `AssignProcessToJobObject`, verifikasi `IsProcessInJob == 1`, tutup handle job via `CloseHandle` → child berhenti dalam <2 detik dan tidak menjadi zombie (`sys_wait4`/reap).
- Uji job **tanpa** flag `0x2000`: tutup handle job → child tetap hidup; kemudian hentikan manual via `sys_kill(pid, SIGKILL)` & reap.
- Uji `TerminateJobObject(h_job, 42)` menghentikan child yang terdaftar.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p linux-host job_object_kill_on_close`
Expected: FAIL (modul `job_object` belum ada).

- [ ] **Step 3: Implement `job_object.rs` and wire into `cef_os_wave5b.rs`, `win64_api.rs`, `kernel32_wave3a.rs`**

- Implementasikan `crates/linux-host/src/job_object.rs`: simpan `JobObjectRecord { id, kill_on_close: bool, assigned_pids: SmallVec<[u32; 8]> }` dilindungi `FutexLock`; pada `release_job_object` bila `kill_on_close == true` kirim `SIGTERM`, poll singkat (maks 200 ms), lalu `SIGKILL` ke PID yang masih hidup.
- Hapus stub `os5b_kernel32_000`, `os5b_kernel32_005`, `os5b_kernel32_041`, `os5b_kernel32_044`, `os5b_kernel32_047`, dan `k32_is_process_in_job` lama di `cef_os_wave5b.rs`, lalu arahkan resolver ke handler di `crate::job_object`.
- Perbarui `win64_close_handle` (melepas `JobObjectId` di luar `FutexLock`) serta panggil `terminate_kill_on_close_jobs_on_exit()` sebelum `sys_exit_group` di `win64_exit_process` & `k32_exit_process`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p linux-host job_object_kill_on_close`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/job_object.rs crates/linux-host/src/lib.rs crates/linux-host/src/cef_os_wave5b.rs crates/linux-host/src/win64_api.rs crates/linux-host/src/kernel32_wave3a.rs
git commit -m "feat(linux-host): implement JobObject with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and TerminateJobObject"
```

---

### Task 5: Real 2-Process End-to-End Integration Tests & Full Workspace Gates

**Files:**
- Create: `crates/wayland-runner/tests/multiprocess_ipc.rs`
- Modify: `crates/wayland-runner/Cargo.toml` (hanya bila diperlukan `[[test]]` — tanpa dependensi baru)

**Interfaces:**
- Consumes: Seluruh fitur Wave A + Wave B (`NamedPipe`, named & anonymous `FileMapping`, `WIN64_GUEST_CMDLINE_UTF8`, `WIN64_IPC_ROOT`, `WIN64_NTSYNC_DEVICE_FD`, `WIN64_INHERITED_HANDLES`, `<ipc>/proc/<pid>.sock` `SCM_RIGHTS`, `JobObject`).
- Produces: Integration test 2-proses nyata yang lulus deterministik di bawah `cargo test -p wayland-runner`.

- [ ] **Step 1: Write the failing 2-process integration test**

Di `crates/wayland-runner/tests/multiprocess_ipc.rs`, tambah test `multiprocess_ipc_pipe_shm_inherited_ntsync_and_remote_dup_succeed`:
- Jalankan 2 proses OS nyata lewat `std::process::Command::new(std::env::current_exe()?)` dengan env `WIN64_MP_ROLE=child` dan argumen `--exact multiprocess_ipc_child_entrypoint --nocapture` (memanggil `linux_host::*` langsung untuk determinisme penuh lintas 2 PID nyata tanpa tergantung kredensial game):
  1. **Wave A lintas-proses:** proses A membuat Named Pipe `\\.\pipe\mp-test-<pid>` + Named `CreateFileMappingA("Local\\mp-shm-<pid>", 4096)` + menulis `[1,2,3,4]`; proses B membaca `GetCommandLineW` (via `set_initial_command_line_raw`), terhubung ke pipe, bertukar pesan `ping`/`pong`, membuka `OpenFileMappingA`, memverifikasi `[1,2,3,4]`, lalu menulis `[9,8,7,6]`.
  2. **Wave B pewarisan fd + `/dev/ntsync` bersama:** proses A membuat event `/dev/ntsync` + `memfd` anonim (`bInheritHandle=TRUE`), mewariskan fd bersih (tanpa `FD_CLOEXEC`) via `CommandExt::pre_exec` + `plan_pre_exec_fd_remap` + env `WIN64_NTSYNC_DEVICE_FD` + `WIN64_INHERITED_HANDLES`; proses B mengadopsi `LinuxNtSyncDevice::from_inherited_fd`, memasang `HandleTable::insert_at`, lalu memakai **nomor `HANDLE` yang identik persis** untuk menulis `[0xCA, 0xFE]` ke `memfd` dan men-signal event induk sehingga `WaitForSingleObject` induk bangun (`WAIT_OBJECT_0`).
  3. **Wave B peer-to-peer `DuplicateHandle` (`SCM_RIGHTS`):** proses B menjalankan listener `<ipc>/proc/<pid_b>.sock` (`handle_peer_dup_connection`); proses A melakukan `push_handle_to_remote` & `pull_handle_from_remote` (dengan `close_source = true`) lintas PID nyata.
  4. Pastikan direktori temp bersih dan 0 proses zombie tertinggal.

- [ ] **Step 2: Run test to verify baseline & pass**

Run: `cargo test -p wayland-runner --test multiprocess_ipc`
Expected: PASS (bila ada kegagalan integrasi nyata antar 2 proses, perbaiki akar masalahnya dengan TDD sebelum lanjut).

- [ ] **Step 3: Run full workspace verification gates**

Run:
```bash
cargo +nightly miri test -p portable-executable -p windows-runtime \
  && cargo test --workspace \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo build --release --workspace \
  && readelf -d target/release/win64-runner
```
Expected: Miri 100% PASS, seluruh workspace test PASS, 0 clippy warnings, release build sukses, `win64-runner` 100% statis (nol `NEEDED`).

- [ ] **Step 4: Commit**

```bash
git add crates/wayland-runner/tests/multiprocess_ipc.rs
git commit -m "test(wayland-runner): add real 2-process IPC integration tests for Wave A and Wave B"
```
