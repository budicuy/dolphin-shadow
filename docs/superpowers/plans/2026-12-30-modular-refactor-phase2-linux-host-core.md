<!-- Copyright (c) budicuy by dolphin developer 2026 -->
# Rencana Implementasi Restrukturisasi Modular Fase 2 (`crates/linux-host` Fondasi: `platform/`, `runtime/`, `ipc/`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menata ulang seluruh fondasi non-DLL `crates/linux-host/src/` ke 3 lapisan kanonik (`platform/`, `runtime/`, `ipc/`) dengan memecah *god files* (`syscall.rs`, `module_loader.rs`, `thread_context.rs` + `thread_manager.rs`, `sync_primitives.rs`, `ipc_handle_passing.rs`), mengekstrak `runtime/state.rs` dari `win64_api.rs`, dan mengekstrak mesin Named Pipe AF_UNIX (`ipc/named_pipe/`) dari `cef_os_wave5b.rs` — 100% *behavior-preserving*.

**Architecture:** Pemindahan modul ke pola `<folder>/mod.rs` secara bertahap per lapisan dengan batas dependensi tegas sesuai Spec §4.6: `platform/` murni syscall/memori/NTSync Linux (nol ketergantungan ke `win32`/`win64_api`/DLL), `runtime/` memegang state global proses (`RuntimeState`, `ActiveRuntimeGuard`, `ACTIVE_RUNTIME_TEST_LOCK`) beserta loader/thread/heap/sync, dan `ipc/` menampung `namespace`, `handle_passing`, serta `named_pipe` (boleh memanggil helper `pub(crate)` dari `runtime/` maupun `win64_api`/`kernel32` selama refactor *behavior-preserving* ini). Modul DLL (`win64_api.rs`, `*_wave*.rs`, `msvcrt_api.rs`, `ws2_32_api.rs`, `dwrite_com.rs`, dll.) tetap di akar sampai Fase 3 (`win32/`).

**Tech Stack:** Rust Edition 2024 (`#![no_std]` + `smallvec`), raw Linux x86-64 syscalls, `/dev/ntsync`, `cargo clippy --workspace --all-targets -- -D warnings`, `mold` linker.

**Spec:** [2026-12-30-multi-game-modular-architecture-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-multi-game-modular-architecture-design.md)

## Global Constraints

- `crates/linux-host` wajib tetap `#![no_std]` tanpa `std`, tanpa `libc`, dan tanpa dependensi baru di luar `smallvec`.
- Setiap file `.rs` baru maupun diubah wajib diawali baris ke-1 persis: `// Copyright (c) budicuy by dolphin developer 2026`.
- Nol `#[allow(...)]`, `#![allow(...)]`, `.unwrap()`, `.expect()`, `dead_code`, maupun kata `dolphin`/`shadow` di luar header baris ke-1 (kecuali assert negatif yang sudah ada).
- Batas ukuran file `AGENTS.md` §10: soft target `<= 600` baris, hard cap `<= 1.000` baris kode produksi non-test, `<= 1.200` baris total file (termasuk `#[cfg(test)]`).
- Konvensi direktori modul: seluruh sub-folder memakai `<folder>/mod.rs`.
- `platform/` dilarang mengimpor `win32`, `win64_api`, `kernel32_wave*`, `cef_os_wave5b`, atau modul DLL lainnya.
- Urutan lock dan `ACTIVE_RUNTIME_TEST_LOCK` tidak boleh berubah atau dilepas.
- Nol nama historis `wave*`, `m1..m9`, `phase*`, `round*`, `MILESTONE_*` pada nama file/folder/pengidentifikasi di dalam `platform/`, `runtime/`, dan `ipc/`.
- Dilarang menyentuh `dolphin-proton`, `/mnt/SSD_Data/GAME/HSR`, atau melakukan `git push`.

## Review Focus

1. **Pelanggaran arah dependensi `platform/`:** Setelah pemindahan `syscall`, `allocator`, `ntsync_device`, `filesystem`, `crash_handler`, `seh_host`, dan `trap_thunk`, `platform/` harus tetap bebas impor ke modul DLL/Win32 — dikunci oleh audit Python di Task 6.
2. **Duplikasi atau pergeseran static global `ACTIVE_RUNTIME` / `ACTIVE_PROCESS_HEAP` / `ACTIVE_RUNTIME_TEST_LOCK`:** Saat mengekstrak `runtime/state.rs` dari `win64_api.rs`, seluruh modul harus merujuk instance `AtomicPtr`/`FutexLock` tunggal yang sama — dikunci oleh seluruh 216 unit test `linux-host` & 36 E2E `executable-runner` dengan `--test-threads=1`.
3. **Regresi layout ABI `#[repr(C)]` pada `TEB`/`PEB`/`ThreadContext` dan `StatLayout`/`PollFdLayout`/`UCredLayout`:** Pemecahan `syscall.rs` dan `thread_context.rs` wajib mempertahankan seluruh `const _: () = assert!(size_of/offset_of!)` — dikunci oleh kompilasi + test + review cabang.
4. **Regresi siklus hidup thread, `OVERLAPPED` Named Pipe reactor, dan `CancelIoEx`:** Ekstraksi `ipc/named_pipe/` dari `cef_os_wave5b.rs` tidak boleh mengubah ordering atomic, ownership `Arc<NamedPipeRecord>`, maupun `Drop` unlink socket — dikunci oleh seluruh unit test named pipe & `multiprocess_ipc` di `wayland-runner`.
5. **Pecahnya re-export akar `linux_host::*` bagi `wayland-runner` dan `executable-runner`:** Re-export di `linux-host/src/lib.rs` harus tetap identik atau seluruh pemanggil lintas-crate diperbarui — dikunci oleh `cargo test --workspace -- --test-threads=1` & `cargo clippy --workspace --all-targets -- -D warnings` di setiap task.

---

### Task 1: Tata `crates/linux-host/src/platform/` & Pecah `platform/syscall/`

**Files:**
- Create: `crates/linux-host/src/platform/mod.rs`
- Move: `allocator.rs`, `ntsync_device.rs`, `filesystem.rs`, `crash_handler.rs`, `seh_host.rs`, `trap_thunk.rs` → `crates/linux-host/src/platform/`
- Create (pecahan `syscall.rs` 2.596 baris):
  - `crates/linux-host/src/platform/syscall/mod.rs` (`FileDescriptor`, `Errno`, konstanta `PROT_*`/`MAP_*`/`O_*`/`AF_*`/`SOCK_*`/`MSG_*`/`F_*`/`SIG*`/`EFD_*`/`MFD_*`/`POLL*`/`SEEK_*`/`ARCH_*`/`CLONE_*`/`SYS_*`, raw `syscall0..6` asm, struct ABI `StatLayout`/`PollFdLayout`/`UCredLayout`/`TimespecLayout` beserta asserts, re-export sub-modul `io`/`mem`/`proc`/`net`/`sync`)
  - `crates/linux-host/src/platform/syscall/io.rs` (`sys_read`, `sys_write`, `sys_pread64`, `sys_pwrite64`, `sys_openat`, `sys_close`, `sys_fstat_size`, `sys_fstat_info`, `sys_lstat`, `sys_ioctl`, `sys_ioctl_fionread`, `sys_lseek`, `sys_ftruncate`, `sys_fsync`, `sys_mkdirat`, `sys_getdents64`, `sys_dup`, `sys_dup2`, `sys_unlinkat`, `sys_symlinkat`, `sys_readlinkat`, `sys_renameat`, `sys_pipe2`, `sys_fcntl`, `sys_poll`)
  - `crates/linux-host/src/platform/syscall/mem.rs` (`sys_mmap`, `sys_mprotect`, `sys_madvise`, `sys_munmap`, `sys_memfd_create`, `sys_getrandom`)
  - `crates/linux-host/src/platform/syscall/proc.rs` (`sys_arch_prctl`, `sys_arch_prctl_get_gs`, `sys_clock_gettime_monotonic_ns`, `sys_clock_gettime_realtime_ns`, `sys_getpid`, `sys_gettid`, `sys_clone_thread`, `sys_exit_thread`, `sys_exit_group`, `sys_rt_sigaction`, `sys_tgkill`, `sys_sigaltstack`, `sys_fork`, `sys_execve`, `sys_wait4`, `sys_kill`)
  - `crates/linux-host/src/platform/syscall/net.rs` (`sys_socket`, `sys_connect`, `sys_bind`, `sys_listen`, `sys_accept4`, `sys_sendto`, `sys_recvfrom`, `sys_sendmsg`, `sys_recvmsg`, `sys_shutdown`, `sys_getsockname`, `sys_getpeername`, `sys_setsockopt`, `sys_getsockopt`, `sys_getsockopt_peercred`)
  - `crates/linux-host/src/platform/syscall/sync.rs` (`sys_futex_wait`, `sys_futex_wait_cleartid`, `sys_futex_wake`, `sys_eventfd2`, `sys_nanosleep`, `sys_sched_yield`)
  - `crates/linux-host/src/platform/syscall/tests.rs` (seluruh unit test dari `syscall.rs:2349..2596`)
- Delete: `crates/linux-host/src/syscall.rs`
- Modify: `crates/linux-host/src/lib.rs`, seluruh referensi internal `crate::{allocator,ntsync_device,filesystem,crash_handler,seh_host,trap_thunk,syscall}` dan lintas-crate `linux_host::{allocator,ntsync_device,filesystem,crash_handler,seh_host,trap_thunk,syscall}`.

**Interfaces:**
- Consumes: `windows_runtime::core::*` & `windows_runtime::sync::ntsync::*` (tanpa dependensi ke `win32`/`win64_api`/DLL).
- Produces: `pub mod platform;` dengan seluruh re-export publik akar `linux_host` (`MmapAllocator`, `CrashAltStackGuard`, `install_current_thread_sigaltstack`, `DirectoryEntryInfo`, `DirectoryEntryKind`, `HostFilesystem`, `LinuxNtSyncDevice`, `Errno`, `FileDescriptor`, `EXCEPTION_*`, `VectoredHandlerTable`, dll.) tetap utuh.

- [ ] **Step 1:** Pindahkan 6 file non-pecahan ke `platform/` via `git mv` dan buat `platform/mod.rs`.
- [ ] **Step 2:** Pecah `syscall.rs` secara verbatim ke `platform/syscall/{mod,io,mem,proc,net,sync,tests}.rs` dan hapus `syscall.rs`. Pastikan tiap file `<= 650` baris.
- [ ] **Step 3:** Perbarui `crates/linux-host/src/lib.rs` dan seluruh jalur impor internal & lintas-crate.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` (518 pass, 0 fail), `cargo clippy --workspace --all-targets -- -D warnings` (0 warning), `wc -l crates/linux-host/src/platform/syscall/*.rs`.
- [ ] **Step 5:** Commit `refactor(linux-host): organize platform layer and split syscall module`.

---

### Task 2: Ekstrak `runtime/state.rs` dari `win64_api.rs` & Tata Modul `runtime/` Dasar

**Files:**
- Create: `crates/linux-host/src/runtime/mod.rs`
- Create: `crates/linux-host/src/runtime/state.rs` (ekstrak `RuntimeState`, `ActiveRuntimeGuard`, `ACTIVE_RUNTIME`, `ACTIVE_PROCESS_HEAP`, `with_active_runtime`, `with_runtime`, `set_last_error_code`, `set_last_error_code_inner`, `get_last_error_code`, `trace_matches_module`, `trace_named_call`, `trace_call`, `writable_fd`, `readable_fd`, dan `#[cfg(test)] pub(crate) static ACTIVE_RUNTIME_TEST_LOCK` beserta helper/struct pendukungnya dari `win64_api.rs`)
- Move: `traced_stub.rs`, `image_loader.rs`, `process_manager.rs`, `process_heap.rs`, `job_object.rs`, `hid_hook.rs` → `crates/linux-host/src/runtime/`
- Split: `sync_primitives.rs` (`1.069` baris) → `crates/linux-host/src/runtime/sync_primitives/{mod,tests}.rs` (`<= 790` prod / `<= 320` tests)
- Delete: `crates/linux-host/src/sync_primitives.rs`
- Modify: `crates/linux-host/src/win64_api.rs` (hapus kode yang diekstrak ke `runtime/state.rs`, impor & re-export publik yang masih dirujuk `lib.rs`/DLL lain), `crates/linux-host/src/lib.rs`, dan seluruh pemanggil internal & lintas-crate.

**Interfaces:**
- Consumes: `platform/` dari Task 1.
- Produces: `pub mod runtime;` dengan `runtime::state::{RuntimeState, ActiveRuntimeGuard, with_active_runtime, with_runtime, set_last_error_code, set_last_error_code_inner, trace_matches_module, trace_named_call, writable_fd, readable_fd}` dan `#[cfg(test)] pub(crate) static ACTIVE_RUNTIME_TEST_LOCK`.

- [ ] **Step 1:** Pindahkan 6 file non-pecahan ke `runtime/` via `git mv`, pecah `sync_primitives.rs` ke `runtime/sync_primitives/{mod,tests}.rs`, buat `runtime/mod.rs`.
- [ ] **Step 2:** Ekstrak `RuntimeState` & state runtime global dari `win64_api.rs` ke `runtime/state.rs` (100% single instance — nol duplikasi `AtomicPtr`/`FutexLock`), lalu arahkan `win64_api.rs` dan `runtime/traced_stub.rs` ke `crate::runtime::state`.
- [ ] **Step 3:** Perbarui `crates/linux-host/src/lib.rs` dan seluruh jalur impor internal & lintas-crate.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` (518 pass, 0 fail), `cargo clippy --workspace --all-targets -- -D warnings` (0 warning), `wc -l crates/linux-host/src/runtime/state.rs crates/linux-host/src/runtime/sync_primitives/*.rs`.
- [ ] **Step 5:** Commit `refactor(linux-host): organize runtime layer, extract runtime state, and split sync_primitives`.

---

### Task 3: Pecah `module_loader.rs` (`2.445` baris) → `runtime/module_loader/`

**Files:**
- Create:
  - `crates/linux-host/src/runtime/module_loader/mod.rs` (`DllCallReason`, `CachedExport`, `LoadedImageData`, `StaticTlsTemplate`, `PendingModuleCallback`, `execute_pending_callbacks`, `ModuleLoader` struct, helper kecil)
  - `crates/linux-host/src/runtime/module_loader/loader.rs` (konstruktor, registrasi builtin, pencarian disk/builtin `OverrideDisk`/`FallbackAfterDisk`, load/refcount/unload)
  - `crates/linux-host/src/runtime/module_loader/imports.rs` (resolusi IAT, forwarder, trap stub, lookup export)
  - `crates/linux-host/src/runtime/module_loader/tls.rs` (`setup_static_tls`, propagasi static TLS, `invoke_tls_callbacks`, `invoke_dll_main`)
  - `crates/linux-host/src/runtime/module_loader/tests.rs` (seluruh unit test dari `module_loader.rs:1800..2445`)
- Delete: `crates/linux-host/src/module_loader.rs`
- Modify: `crates/linux-host/src/runtime/mod.rs`, `crates/linux-host/src/lib.rs`, seluruh pemanggil `module_loader`.

**Interfaces:**
- Consumes: `platform/` & `runtime/state.rs`.
- Produces: `pub mod module_loader;` pada `runtime/` dengan API publik `DllCallReason`, `ModuleLoader`, `PendingModuleCallback`, `StaticTlsTemplate`, `execute_pending_callbacks` tetap identik.

- [ ] **Step 1:** Pecah `module_loader.rs` menjadi `runtime/module_loader/{mod,loader,imports,tls,tests}.rs` (tiap file `<= 750` baris) dan hapus `module_loader.rs`.
- [ ] **Step 2:** Perbarui `runtime/mod.rs`, `lib.rs`, dan seluruh jalur impor internal & lintas-crate.
- [ ] **Step 3:** Verifikasi `cargo test --workspace -- --test-threads=1` (518 pass, 0 fail), `cargo clippy --workspace --all-targets -- -D warnings` (0 warning), `wc -l crates/linux-host/src/runtime/module_loader/*.rs`.
- [ ] **Step 4:** Commit `refactor(linux-host): split module_loader into domain submodules`.

---

### Task 4: Gabung & Pecah `thread_context.rs` + `thread_manager.rs` + `thread_suspend.rs` → `runtime/thread/`

**Files:**
- Create:
  - `crates/linux-host/src/runtime/thread/mod.rs` (re-export seluruh tipe & fungsi publik dari `teb_peb`, `context`, `manager`, `suspend`)
  - `crates/linux-host/src/runtime/thread/teb_peb.rs` (layout `ListEntry64`, `PebLdrData`, `RtlUserProcessParameters`, `ProcessEnvironmentBlock`, `ThreadEnvironmentBlock` beserta compile-time asserts & setup GS)
  - `crates/linux-host/src/runtime/thread/context.rs` (`FlsCallbackFn`, `ThreadContext` & implementasi slot TLS/FLS/lifecycle)
  - `crates/linux-host/src/runtime/thread/manager.rs` (`ThreadManager`, `RawCloneSpawner`, `ThreadControlBlock`, `prepare_child_bootstrap`, `run_child_bootstrap_and_return`, `spawn_guest_thread`, dll.)
  - `crates/linux-host/src/runtime/thread/suspend.rs` (dari `thread_suspend.rs`: signal-based suspend/resume)
  - `crates/linux-host/src/runtime/thread/tests.rs` (gabungan unit test dari ketiganya; pecah menjadi `tests/{context,manager,suspend}.rs` bila > 900 baris)
- Delete: `crates/linux-host/src/thread_context.rs`, `crates/linux-host/src/thread_manager.rs`, `crates/linux-host/src/thread_suspend.rs`
- Modify: `crates/linux-host/src/runtime/mod.rs`, `crates/linux-host/src/lib.rs`, seluruh pemanggil `thread_context`, `thread_manager`, `thread_suspend`.

**Interfaces:**
- Consumes: `platform/` & `runtime/{state,module_loader}`.
- Produces: `pub mod thread;` pada `runtime/` dengan seluruh re-export publik akar `linux_host` tetap utuh.

- [ ] **Step 1:** Pecah `thread_context.rs`, `thread_manager.rs`, dan `thread_suspend.rs` ke `runtime/thread/{mod,teb_peb,context,manager,suspend,tests*}.rs` (tiap file `<= 1.000` prod / `<= 1.200` total) dan hapus 3 file lama.
- [ ] **Step 2:** Perbarui `runtime/mod.rs`, `lib.rs`, dan seluruh jalur impor internal & lintas-crate.
- [ ] **Step 3:** Verifikasi `cargo test --workspace -- --test-threads=1` (518 pass, 0 fail), `cargo clippy --workspace --all-targets -- -D warnings` (0 warning), `wc -l crates/linux-host/src/runtime/thread/*.rs`.
- [ ] **Step 4:** Commit `refactor(linux-host): unify and split thread subsystem under runtime/thread`.

---

### Task 5: Tata `crates/linux-host/src/ipc/` & Ekstrak `ipc/named_pipe/` dari `cef_os_wave5b.rs`

**Files:**
- Create: `crates/linux-host/src/ipc/mod.rs`
- Move: `ipc_namespace.rs` → `crates/linux-host/src/ipc/namespace.rs`
- Split: `ipc_handle_passing.rs` (`1.182` baris) → `crates/linux-host/src/ipc/handle_passing/{mod,tests}.rs` (`<= 740` prod / `<= 470` tests)
- Delete: `crates/linux-host/src/ipc_handle_passing.rs`
- Create (ekstrak mesin Named Pipe AF_UNIX dari `cef_os_wave5b.rs`):
  - `crates/linux-host/src/ipc/named_pipe/mod.rs` (tabel pipa, `NamedPipeRecord`, `Drop`, reactor async OVERLAPPED, `CancelIoEx`, create/accept/lookup/release)
  - `crates/linux-host/src/ipc/named_pipe/io.rs` (`connect`, `disconnect`, read/write/peek/wait/transact named pipe)
  - `crates/linux-host/src/ipc/named_pipe/tests.rs` (unit test named pipe dari `cef_os_wave5b.rs`)
- Modify: `crates/linux-host/src/cef_os_wave5b.rs` (hapus blok mesin Named Pipe yang sudah diekstrak, arahkan ke `crate::ipc::named_pipe::*`), `crates/linux-host/src/lib.rs`, dan seluruh pemanggil `ipc_namespace` / `ipc_handle_passing` / helper named pipe.

**Interfaces:**
- Consumes: `platform/`, `runtime/{state,thread}`, dan helper `pub(crate)` `kernel32_wave3a::{OverlappedLayout, complete_overlapped_io*}` / `win64_api::*` (per Spec §4.6).
- Produces: `pub mod ipc;` (`namespace`, `handle_passing`, `named_pipe`) yang siap dipanggil wrapper `win32/kernel32/pipe_io.rs` pada Fase 3.

- [ ] **Step 1:** Pindahkan `ipc_namespace.rs` → `ipc/namespace.rs`, pecah `ipc_handle_passing.rs` → `ipc/handle_passing/{mod,tests}.rs`, buat `ipc/mod.rs`.
- [ ] **Step 2:** Ekstrak blok Named Pipe AF_UNIX & unit test-nya dari `cef_os_wave5b.rs` ke `ipc/named_pipe/{mod,io,tests}.rs` (tiap file `<= 1.000` prod / `<= 1.200` total); sisakan wrapper & resolver tipis di `cef_os_wave5b.rs` memanggil `crate::ipc::named_pipe::*`.
- [ ] **Step 3:** Perbarui `crates/linux-host/src/lib.rs` dan seluruh impor internal & lintas-crate.
- [ ] **Step 4:** Verifikasi `cargo test --workspace -- --test-threads=1` (518 pass, 0 fail), `cargo clippy --workspace --all-targets -- -D warnings` (0 warning), `wc -l crates/linux-host/src/ipc/named_pipe/*.rs crates/linux-host/src/ipc/handle_passing/*.rs`.
- [ ] **Step 5:** Commit `refactor(linux-host): organize ipc layer and extract named_pipe engine`.

---

### Task 6: Gerbang Audit & Verifikasi Penuh Fase 2

**Files:**
- Verify (read-only audit): `crates/linux-host/src/{platform,runtime,ipc}/**`, `target/release/win64-runner`

- [ ] **Step 1:** Jalankan audit otomatis Python pada `crates/linux-host/src/{platform,runtime,ipc}/**/*.rs`:
  - `bad_hdr=0`, `over_prod(>1000)=0`, `over_tot(>1200)=0`, `bad_name=0`, `bad_ident=0` (nol `wave*`/`milestone_*`), `allows=0`, `unwraps=0`, `bad_dolphin_shadow=0`.
  - Pastikan `platform/**/*.rs` memiliki `0` impor ke `win32`, `win64_api`, `kernel32_wave*`, `cef_os_wave5b`, atau modul DLL lainnya.
- [ ] **Step 2:** Jalankan `cargo test --workspace -- --test-threads=1`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release --workspace`, dan `readelf -d target/release/win64-runner` (100% statis).
