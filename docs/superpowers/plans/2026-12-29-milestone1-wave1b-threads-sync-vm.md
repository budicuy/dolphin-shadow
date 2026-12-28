# Dolphin-Shadow Milestone 1 — Wave 1B Implementation Plan (Multi-Threading Nyata, NTSync Penuh, Sinkronisasi Futex & Virtual Memory)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menambahkan eksekusi multi-thread Linux `clone` nyata dengan `TEB`/`GS` dan PE Static TLS (`gs:[0x58]`) per thread, primitif sinkronisasi `/dev/ntsync` lengkap (Mutex, Semaphore, `WaitForMultipleObjects` `WAIT_ANY`/`WAIT_ALL`), primitif user-space `futex` (`CriticalSection`, `SRWLock`, `ConditionVariable`), serta pelacakan virtual memory penuh (`MEM_RESERVE`/`MEM_COMMIT`/`MEM_DECOMMIT`/`MEM_RELEASE`, `VirtualProtect`, `VirtualQuery`) — dengan keamanan konkurensi penuh (`FutexLock<SharedRuntimeState>` + per-thread `ThreadContext`) yang dibuktikan oleh fixture PE64 freestanding `threads_sync_vm_test.exe`.

**Architecture:** Logika bebas syscall (`virtual_memory.rs`, perluasan `nt_types.rs`, `handle_table.rs`, `ntsync.rs`, dan `symbol_registry.rs`) tetap berada di `windows-runtime` agar 100% lulus `cargo +nightly miri test`. Seluruh syscall baru (`dup`, `futex`, `clone`, `exit`), driver kernel `/dev/ntsync` (Mutex/Semaphore/`WAIT_ALL`), `sync_primitives.rs` (`FutexLock`, `CriticalSection`, `SRWLock`, `ConditionVariable`), `thread_manager.rs` (guard-paged stack + `CLONE_CHILD_CLEARTID`), serta pemisahan `SharedRuntimeState` terkunci dari `ThreadContext` per-thread berada di `linux-host`.

**Tech Stack:** Rust `edition = "2024"` (`rustc 1.100.1` stable, `rustc 1.103.0-nightly` + `miri`), `smallvec = { version = "1.16", default-features = false }`, raw Linux x86-64 syscalls (`/dev/ntsync` kernel `7.4.0`), `clang` + `llvm-dlltool` + `lld-link` untuk membangun fixture PE64 di Linux.

**Spec:** `docs/superpowers/specs/2026-12-29-milestone1-dxvk-foundation-design.md`

## Global Constraints

- **Baseline & Isolasi:** Mulai dari commit `a763c42` (`main`) di `/home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow`. Dilarang menyentuh `/home/budicuy/Dokumen/PROJEK/PROJEK/dolphin-proton`.
- **Header Copyright & Penamaan:** Baris pertama setiap `.rs` wajib persis `// Copyright (c) budicuy by dolphin developer 2026`. Nol kata `dolphin`/`shadow` di crate, modul, tipe, fungsi, variabel, nama binary, `Cargo.toml`, maupun output CLI (kecuali nama folder root dan baris header copyright).
- **Lint Nol-Supresi & Nol `dead_code`:** Nol `#[allow(...)]`, nol `#![allow(...)]`, nol `.unwrap()`, nol `.expect()`, `dead_code = "deny"`, `clippy::all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `too-many-arguments-threshold = 12` di `clippy.toml`. Tidak menambahkan `clippy::pedantic`.
- **Disiplin Tipe Data & ABI (`AGENTS.md` §7):**
  - Newtype `#[repr(transparent)]`: `ThreadId(u32)`, `ProcessId(u32)`, `ThreadObjectId(u32)` di `windows-runtime/src/nt_types.rs` (tanpa mengoper integer mentah antar-domain).
  - Struct biner `#[repr(C)]` (`MemoryBasicInformation` 48B, `NtSyncSemArgs` 8B, `NtSyncMutexArgs` 8B, `CriticalSectionLayout` 40B, `SrwLockLayout` 8B, `ConditionVariableLayout` 8B, `HostTebPage`) dan seluruh handler `extern "win64"` wajib fixed-width (`u8`/`u16`/`u32`/`u64`/`i32`/`i64`, nol `usize`/`isize`) dengan compile-time `size_of` dan `offset_of!` assertions.
  - Enum pengganti parameter `bool` berderet (`WaitMode`, `MemoryState`, `MemoryProtection`, `LockMode`).
  - Konversi & aritmetika aman (`TryFrom`, `from_le_bytes`/`to_le_bytes`, `checked_*`), `NonNull<T>`/`NonZero*`, strict provenance pointer (`byte_add`/`byte_sub`/`addr`, tanpa round-trip `ptr as usize as *mut T`).
- **Miri & Standar Komentar:** Crate inti (`portable-executable`, `windows-runtime`) wajib lulus `cargo +nightly miri test`. Semua item publik & helper non-trivial memakai Linux kernel-doc (`/// nama - ringkasan`, `# Parameters`, `# Returns`, `# Errors`, `# Context`); setiap blok `unsafe` wajib diawali `// SAFETY:`.
- **NTSync-only & Zero `std`/`libc`:** Hanya `/dev/ntsync` untuk sinkronisasi waitable kernel (`Event`, `Mutex`, `Semaphore`, `Thread` done event) dan raw `futex` untuk primitif user-space (`CriticalSection`, `SRWLock`, `ConditionVariable`, `FutexLock`). Tanpa fallback Fsync/Esync, tanpa X11, tanpa `std`/`libc` di 4 crate inti.
- **Konkurensi Aman:** Dilarang memegang `FutexLock<SharedRuntimeState>` saat melakukan blocking wait (`ntsync` wait, `futex` wait, `nanosleep`, I/O panjang) maupun saat memanggil kode guest (`DllMain`, TLS callback, FLS destructor, thread `start_routine`).
- **Non-Goals Wave 1B:** Tidak ada SEH/`.pdata` unwind/`RaiseException` (Wave 1C), tidak ada `USER32`/`GDI32`/`ADVAPI32`/`SETUPAPI`/`VERSION`/Wayland/Vulkan (M2), dan tidak ada pengisian Static TLS retroaktif ke worker thread yang sudah berjalan saat `LoadLibrary` baru.

## Review Focus

1. **Deadlock akibat memegang `FutexLock<SharedRuntimeState>` saat blocking wait atau callback guest:** Worker thread yang memanggil `SetEvent`/`ReleaseMutex`/`WakeConditionVariable` sementara main thread tidur di `WaitForSingleObject`/`WaitForMultipleObjects`/`SleepConditionVariableSRW` akan langsung deadlock jika lock shared masih dipegang; semua operasi blocking wajib memakai snapshot handle/fd atau pointer objek lalu melepas lock sebelum masuk syscall wait. -> Dikunci di **Task 2**, **Task 4**, dan **Task 5**.
2. **Use-after-free stack/TEB thread saat `CloseHandle` atau `WaitForSingleObject` selesai lebih cepat dari `SYS_EXIT` child:** Child thread tidak boleh di-`munmap` stack-nya sebelum kernel men-nol-kan `CLONE_CHILD_CLEARTID` via futex; `ThreadControlBlock` wajib memakai atomic `ref_count` agar `CloseHandle` sebelum thread keluar aman. -> Dikunci di **Task 4** dan **Task 5**.
3. **Aliasing/double-close pada `DuplicateHandle` dan recursive `Mutex` owner `/dev/ntsync`:** `DuplicateHandle` pada objek `NtSync*` atau `File` wajib memakai `sys_dup` agar kedua handle memiliki fd independen (tanpa double-close), dan `Mutex` `/dev/ntsync` wajib memakai `owner: sys_gettid()` serta menolak `ReleaseMutex` dari thread non-pemilik. -> Dikunci di **Task 2** dan **Task 5**.
4. **Spurious wakeup / lost wakeup pada `SRWLock` & `ConditionVariable` serta alignment `VirtualMemoryTracker`:** `SleepConditionVariableSRW` wajib mengambil snapshot sequence counter sebelum melepas `SRWLock`, memverifikasi wake/timeout tepat, dan selalu meng-acquire kembali `SRWLock` sesuai mode (`Exclusive` atau `Shared`); `VirtualMemoryTracker` wajib menolak `VirtualFree(MEM_RELEASE)` pada alamat non-`allocation_base` atau ukuran tidak cocok serta memecah/menggabung rentang halaman secara akurat saat `MEM_COMMIT`/`MEM_DECOMMIT`/`VirtualProtect`. -> Dikunci di **Task 1**, **Task 3**, dan **Task 6**.
5. **Reentransi & race kondisi pada Static TLS (`gs:[0x58]`) dan `last_error_value` (`gs:[0x68]`) antar-thread:** Dua thread paralel wajib memiliki blok `.tls`, slot `Tls*`/`Fls*`, dan `GetLastError()` yang terisolasi penuh tanpa saling menimpa. -> Dikunci di **Task 4** dan **Task 6**.

---

## Peta File Perubahan Wave 1B

```text
crates/windows-runtime/src/
├── nt_types.rs        # Modify: tambah ThreadId, ProcessId, ThreadObjectId, WaitMode, MemoryState, MemoryProtection
├── handle_table.rs    # Modify: tambah HandleEntry::{NtSyncMutex, NtSyncSemaphore, Thread}
├── virtual_memory.rs  # Create: MemoryBasicInformation (48B) & VirtualMemoryTracker (Miri-pure)
├── ntsync.rs          # Modify: tambah create/release semaphore & mutex, wait_multiple + MockNtSyncBackend
├── symbol_registry.rs # Modify: tambah 29 simbol Wave 1B (WAVE_ONE_B_SYMBOLS, total 98 simbol)
└── lib.rs             # Modify: re-export modul & tipe baru

crates/linux-host/src/
├── syscall.rs         # Modify: tambah sys_dup, sys_futex_wait, sys_futex_wake, sys_clone_thread, sys_exit_thread
├── ntsync_device.rs   # Modify: implementasi Semaphore, Mutex, WAIT_ANY, WAIT_ALL + wait raw lock-free
├── sync_primitives.rs # Create: FutexLock<T>, CriticalSectionLayout (40B), SrwLockLayout (8B), ConditionVariableLayout (8B)
├── thread_context.rs  # Modify: offset_of!(0x58), HostTebPage, current_thread_context() via gs:[0x30]
├── thread_manager.rs  # Create: ThreadControlBlock, guard-paged stack, clone + CLONE_CHILD_CLEARTID, TLS snapshot
├── module_loader.rs   # Modify: helper snapshot_tls_templates() & take_thread_callbacks(reason)
├── msvcrt_api.rs      # Modify: migrasi ke with_shared_runtime & current_thread_context
├── win64_api.rs       # Modify: FutexLock<SharedRuntimeState>, VirtualMemoryTracker, 29 handler Wave 1B
├── image_loader.rs    # Modify: inisialisasi SharedRuntimeState + HostTebPage, inspect pakai wave_one_b()
└── lib.rs             # Modify: re-export sync_primitives & thread_manager

fixtures/windows-m1/
├── kernel32_m1.def         # Modify: tambah ekspor 29 simbol Wave 1B
├── threads_sync_vm_test.c  # Create: suite multi-thread, Mutex/Sem/WaitAll, CS, SRW/CV, VirtualMemory
└── build_fixtures.sh       # Modify: kompilasi threads_sync_vm_test.exe

crates/executable-runner/tests/
└── end_to_end.rs      # Modify: tambah E2E test Wave 1B & audit DXVK inspect delta
```

---

### Task 1: `windows-runtime` — Newtype Thread/VM, `HandleEntry`, `VirtualMemoryTracker`, & `WAVE_ONE_B_SYMBOLS`

**Files:**
- Modify: `crates/windows-runtime/src/nt_types.rs`
- Modify: `crates/windows-runtime/src/handle_table.rs`
- Create: `crates/windows-runtime/src/virtual_memory.rs`
- Modify: `crates/windows-runtime/src/symbol_registry.rs`
- Modify: `crates/windows-runtime/src/lib.rs`

**Interfaces:**
- Consumes: `portable_executable::VirtualAddress`, `smallvec::SmallVec`.
- Produces:
  - `nt_types.rs`:
    - `#[repr(transparent)] pub struct ThreadId(pub u32);` (`const` assert `size_of == 4`)
    - `#[repr(transparent)] pub struct ProcessId(pub u32);` (`const` assert `size_of == 4`)
    - `#[repr(transparent)] pub struct ThreadObjectId(pub u32);` (`const` assert `size_of == 4`)
    - `pub enum WaitMode { Any, All }` (dengan `pub const fn from_win32_flag(value: i32) -> Self`)
    - `pub enum MemoryState { Free, Reserve, Commit }`
    - `pub enum MemoryProtection { NoAccess, ReadOnly, ReadWrite, Execute, ExecuteRead, ExecuteReadWrite }` (dengan `from_win32_flags(u32) -> Option<Self>` dan `to_win32_flags(self) -> u32`)
  - `handle_table.rs`: tambah varian `HandleEntry::NtSyncMutex(NtSyncObjectId)`, `HandleEntry::NtSyncSemaphore(NtSyncObjectId)`, `HandleEntry::Thread(ThreadObjectId)`.
  - `virtual_memory.rs`:
    - `#[repr(C)] pub struct MemoryBasicInformation` (`48` byte, `const` assert `size_of == 48`, `offset_of!(region_size) == 0x18`, `offset_of!(state) == 0x20`, `offset_of!(protect) == 0x24`).
    - `pub enum VirtualMemoryError { InvalidAddress, InvalidRange, Overlap, NotReserved, CapacityExceeded }`
    - `pub struct VirtualMemoryTracker` (`new`, `reserve`, `commit`, `decommit`, `release`, `protect`, `query`, `find_allocation`, `allocations`) — berbasis `SmallVec<[RegionEntry; 32]>`.
  - `symbol_registry.rs`:
    - 29 varian baru `SymbolId`: `CreateThread`, `ExitThread`, `GetExitCodeThread`, `GetThreadId`, `GetCurrentThread`, `GetCurrentProcess`, `DuplicateHandle`, `CreateEventA`, `CreateMutexW`, `ReleaseMutex`, `CreateSemaphoreA`, `CreateSemaphoreW`, `ReleaseSemaphore`, `WaitForMultipleObjects`, `InitializeCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection`, `DeleteCriticalSection`, `InitializeSRWLock`, `AcquireSRWLockExclusive`, `ReleaseSRWLockExclusive`, `AcquireSRWLockShared`, `ReleaseSRWLockShared`, `InitializeConditionVariable`, `SleepConditionVariableSRW`, `WakeConditionVariable`, `WakeAllConditionVariable`, `VirtualProtect`, `VirtualQuery`.
    - `pub const WAVE_ONE_B_SYMBOLS: [SymbolEntry; 98]` dan `SymbolRegistry::wave_one_b()`.

- [ ] **Step 1: Tulis stub & unit test gagal (RED) untuk `virtual_memory.rs`, `handle_table.rs`, dan `symbol_registry.rs`**

  Uji di bawah Miri (tanpa `.unwrap()`/`.expect()`):
  - `virtual_memory_reserve_commit_protect_decommit_release_lifecycle` *(Review Focus #4)*: reserve `0x4000` di `0x1000_0000`, commit halaman tengah `0x1000_1000..0x1000_2000` (`ReadWrite`), `protect` ke `ReadOnly` (verifikasi `old_protect == ReadWrite`), `query` tiap sub-rentang (`Reserve`/`Commit`/`Reserve`), `decommit` halaman tengah, verifikasi kembali `Reserve`, lalu `release(0x1000_0000)`.
  - `virtual_memory_rejects_misaligned_release_overlap_and_unreserved_commit` *(Review Focus #4)*: `release(0x1000_1000)` (bukan `allocation_base`) mengembalikan `Err(InvalidAddress)`; `reserve` tumpang tindih mengembalikan `Err(Overlap)`; `commit` pada rentang yang belum di-reserve mengembalikan `Err(NotReserved)`.
  - `virtual_memory_coalesces_adjacent_matching_regions_and_spills_inline`: commit dua halaman bersebelahan dengan proteksi sama lalu `query` mengembalikan `region_size == 0x2000`; buat >32 region untuk memverifikasi spill `SmallVec`.
  - `handle_table_stores_mutex_semaphore_and_thread_entries`.
  - `symbol_registry_resolves_all_ninety_eight_wave_one_b_symbols`.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan (RED)**

  Run: `cargo test -p windows-runtime`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `nt_types.rs`, `handle_table.rs`, `virtual_memory.rs`, `symbol_registry.rs`, dan `lib.rs`**

  - Gunakan `checked_add`/`checked_sub` untuk seluruh aritmetika batas halaman `PAGE_SIZE = 0x1000`.
  - `MemoryBasicInformation` menggunakan field fixed-width: `base_address: u64`, `allocation_base: u64`, `allocation_protect: u32`, `partition_id: u16`, `padding0: u16`, `region_size: u64`, `state: u32`, `protect: u32`, `memory_type: u32` (`MEM_PRIVATE = 0x20000`), `padding1: u32`.
  - `VirtualMemoryTracker::query` mengembalikan `MemoryState::Free` dengan `base_address` ter-align halaman untuk alamat yang belum terlacak.
  - Perbarui `WAVE_ONE_B_SYMBOLS` tanpa menduplikasi simbol; pertahankan `MILESTONE_ZERO_SYMBOLS` (24) dan `WAVE_ONE_A_SYMBOLS` (69) tetap utuh untuk regresi test lama.

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**

  Run: `cargo test -p windows-runtime && cargo +nightly miri test -p windows-runtime && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/windows-runtime/
  git commit -m "feat(windows-runtime): add Wave 1B domain types, VirtualMemoryTracker, HandleEntry variants, and 98-symbol registry"
  ```

---

### Task 2: Raw Syscalls & `/dev/ntsync` Lengkap (Semaphore, Mutex, `WAIT_ANY`/`WAIT_ALL`)

**Files:**
- Modify: `crates/windows-runtime/src/ntsync.rs`
- Modify: `crates/linux-host/src/syscall.rs`
- Modify: `crates/linux-host/src/ntsync_device.rs`

**Interfaces:**
- Consumes: `ThreadId`, `NtSyncObjectId`, `WaitMode`, `INFINITE`.
- Produces:
  - `windows_runtime::ntsync`:
    - `pub enum NtSyncWaitMultipleOutcome { Signaled(u32), TimedOut }`
    - `NtSyncError` tambahan: `NotOwner`, `MaxCountExceeded`.
    - Perluasan `NtSyncBackend`:
      - `fn create_semaphore(&mut self, initial_count: u32, max_count: u32) -> Result<NtSyncObjectId, NtSyncError>;`
      - `fn release_semaphore(&mut self, id: NtSyncObjectId, release_count: u32) -> Result<u32, NtSyncError>;`
      - `fn create_mutex(&mut self, initial_owner: Option<ThreadId>) -> Result<NtSyncObjectId, NtSyncError>;`
      - `fn release_mutex(&mut self, id: NtSyncObjectId, owner: ThreadId) -> Result<u32, NtSyncError>;`
      - `fn wait_multiple(&mut self, ids: &[NtSyncObjectId], mode: WaitMode, timeout_ms: u32) -> Result<NtSyncWaitMultipleOutcome, NtSyncError>;`
  - `linux_host::syscall`:
    - `pub fn sys_dup(fd: FileDescriptor) -> Result<FileDescriptor, Errno>;` (`SYS_DUP = 32`)
    - `pub fn sys_futex_wait(addr: *const AtomicU32, expected: u32, timeout_ns: Option<u64>) -> Result<(), Errno>;` (`SYS_FUTEX = 202`, `FUTEX_WAIT_PRIVATE = 128`)
    - `pub fn sys_futex_wake(addr: *const AtomicU32, count: i32) -> Result<usize, Errno>;` (`FUTEX_WAKE_PRIVATE = 129`)
    - `pub unsafe fn sys_clone_thread(flags: u64, stack_top: *mut u8, parent_tid: *mut u32, child_tid: *mut u32, entry: extern "C" fn(*mut u8) -> !, arg: *mut u8) -> Result<u32, Errno>;` (`SYS_CLONE = 56`, naked/inline asm child branch memanggil `entry(arg)` tanpa menyentuh stack parent!)
    - `pub fn sys_exit_thread(code: i32) -> !;` (`SYS_EXIT = 60`)
    - Konstanta `CLONE_VM`, `CLONE_FS`, `CLONE_FILES`, `CLONE_SIGHAND`, `CLONE_THREAD`, `CLONE_SYSVSEM`, `CLONE_PARENT_SETTID`, `CLONE_CHILD_CLEARTID`, `Errno::EAGAIN = Errno(11)`, `Errno::EPERM = Errno(1)`, `Errno::EOVERFLOW = Errno(75)`.
  - `linux_host::ntsync_device::LinuxNtSyncDevice`:
    - `pub fn device_fd(&self) -> FileDescriptor;`
    - `pub fn wait_single_raw(device_fd: FileDescriptor, id: NtSyncObjectId, timeout_ms: u32) -> Result<NtSyncWaitOutcome, NtSyncError>;` *(dipanggil di luar `FutexLock` — Review Focus #1)*
    - `pub fn wait_multiple_raw(device_fd: FileDescriptor, ids: &[NtSyncObjectId], mode: WaitMode, timeout_ms: u32) -> Result<NtSyncWaitMultipleOutcome, NtSyncError>;` *(dipanggil di luar `FutexLock` — Review Focus #1)*
    - `pub fn release_semaphore_raw(id: NtSyncObjectId, release_count: u32) -> Result<u32, NtSyncError>;`
    - `pub fn release_mutex_raw(id: NtSyncObjectId, owner: ThreadId) -> Result<u32, NtSyncError>;`
    - `pub fn set_event_raw(id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError>;`
    - `pub fn reset_event_raw(id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError>;`

- [ ] **Step 1: Tulis unit test gagal (RED) di `ntsync.rs` (Miri), `syscall.rs`, dan `ntsync_device.rs` (`/dev/ntsync` nyata)**

  - `ntsync.rs` (`MockNtSyncBackend`):
    - `mock_ntsync_semaphore_respects_count_and_max_limit`
    - `mock_ntsync_mutex_supports_recursion_and_rejects_wrong_owner` *(Review Focus #3)*
    - `mock_ntsync_wait_multiple_any_and_all_semantics`
  - `syscall.rs`:
    - `syscall_dup_creates_independent_descriptor`
    - `syscall_futex_wait_returns_eagain_on_mismatch_and_times_out`
  - `ntsync_device.rs`:
    - `linux_ntsync_semaphore_acquire_release_and_overflow_against_real_kernel`
    - `linux_ntsync_mutex_recursive_owner_and_wrong_owner_rejected` *(Review Focus #3)*
    - `linux_ntsync_wait_multiple_any_returns_index_and_all_waits_for_every_object`

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan (RED)**

  Run: `cargo test -p windows-runtime -p linux-host`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `ntsync.rs`, `syscall.rs`, dan `ntsync_device.rs`**

  - Konstanta terverifikasi `/usr/include/linux/ntsync.h`:
    - `NTSYNC_IOC_CREATE_SEM = 0x4008_4E80` (`NtSyncSemArgs { count: u32, max: u32 }`, 8B)
    - `NTSYNC_IOC_SEM_RELEASE = 0xC004_4E81` (`u32`)
    - `NTSYNC_IOC_CREATE_MUTEX = 0x4008_4E84` (`NtSyncMutexArgs { owner: u32, count: u32 }`, 8B)
    - `NTSYNC_IOC_MUTEX_UNLOCK = 0xC008_4E85` (`NtSyncMutexArgs { owner: u32, count: u32 }`, 8B)
    - `NTSYNC_IOC_WAIT_ANY = 0xC028_4E82` (`NtSyncWaitArgs`, 40B, **`owner: sys_gettid()` wajib**)
    - `NTSYNC_IOC_WAIT_ALL = 0xC028_4E83` (`NtSyncWaitArgs`, 40B, **`owner: sys_gettid()` wajib**)
  - Pada `sys_clone_thread`: gunakan inline asm `syscall` (`SYS_CLONE = 56`, arg `rdi=flags`, `rsi=stack_top`, `rdx=parent_tid`, `r10=child_tid`, `r8=0`); simpan `entry` dan `arg` di register callee-saved atau langsung di `stack_top` (aligned 16B) agar child langsung melakukan `pop rdi; pop rax; jmp rax` saat `rax == 0` tanpa pernah mengakses frame stack parent.
  - Pada `LinuxNtSyncDevice::wait_multiple_raw`: dukung `ids.len() == 0` → `NtSyncError::InvalidObject`, simpan array `fd` inline (`SmallVec<[i32; 64]>`), dan kembalikan `args.index` untuk `WaitMode::Any` atau `0` untuk `WaitMode::All`.

- [ ] **Step 4: Verifikasi test, Miri, dan Clippy (GREEN)**

  Run: `cargo test -p windows-runtime -p linux-host && cargo +nightly miri test -p windows-runtime && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/windows-runtime/src/ntsync.rs crates/linux-host/src/syscall.rs crates/linux-host/src/ntsync_device.rs
  git commit -m "feat(linux-host): add dup/futex/clone/exit syscalls and full /dev/ntsync mutex, semaphore, and wait-multiple support"
  ```

---

### Task 3: `linux-host/src/sync_primitives.rs` — `FutexLock<T>`, `CriticalSection`, `SRWLock`, & `ConditionVariable`

**Files:**
- Create: `crates/linux-host/src/sync_primitives.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `crate::syscall::{Errno, sys_futex_wait, sys_futex_wake, sys_gettid}`, `windows_runtime::INFINITE`.
- Produces:
  - `pub struct FutexLock<T>` (`pub const fn new(value: T) -> Self`, `pub fn lock(&self) -> FutexLockGuard<'_, T>` — `Deref`/`DerefMut`/`Drop`, 3-state `AtomicU32`: `0 = unlocked`, `1 = locked`, `2 = contended`).
  - `#[repr(C)] pub struct CriticalSectionLayout` (`40` byte, `const` assert `size_of == 40`):
    - `pub fn initialize(ptr: *mut CriticalSectionLayout);`
    - `pub fn enter(ptr: *mut CriticalSectionLayout);` (rekursif per `sys_gettid()`)
    - `pub fn leave(ptr: *mut CriticalSectionLayout);`
    - `pub fn delete(ptr: *mut CriticalSectionLayout);`
  - `#[repr(C)] pub struct SrwLockLayout` (`8` byte, `const` assert `size_of == 8`):
    - `pub enum LockMode { Exclusive, Shared }`
    - `pub fn initialize(ptr: *mut SrwLockLayout);`
    - `pub fn acquire_exclusive(ptr: *mut SrwLockLayout);`
    - `pub fn release_exclusive(ptr: *mut SrwLockLayout);`
    - `pub fn acquire_shared(ptr: *mut SrwLockLayout);`
    - `pub fn release_shared(ptr: *mut SrwLockLayout);`
  - `#[repr(C)] pub struct ConditionVariableLayout` (`8` byte, `const` assert `size_of == 8`):
    - `pub fn initialize(ptr: *mut ConditionVariableLayout);`
    - `pub fn sleep_srw(cv: *mut ConditionVariableLayout, srw: *mut SrwLockLayout, timeout_ms: u32, mode: LockMode) -> bool;` (`false` bila timeout)
    - `pub fn wake_one(cv: *mut ConditionVariableLayout);`
    - `pub fn wake_all(cv: *mut ConditionVariableLayout);`

- [ ] **Step 1: Tulis unit test gagal (RED) di `sync_primitives.rs`**

  Uji dengan thread nyata (memakai `sys_clone_thread` + futex join helper kecil khusus `#[cfg(test)]` — tanpa `std`):
  - `futex_lock_serializes_concurrent_counter_updates` (2 thread × 10_000 inkremen → tepat `20_000`).
  - `critical_section_supports_nested_recursion_and_mutual_exclusion`.
  - `srw_lock_allows_multiple_readers_and_serializes_writers`.
  - `condition_variable_producer_consumer_and_timeout_behave_accurately` *(Review Focus #4)*: `sleep_srw` timeout `5 ms` mengembalikan `false` dan tetap memegang kembali `SRWLock`; producer-consumer 2 thread mentransfer seluruh item tanpa hilang wakeup atau deadlock.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan (RED)**

  Run: `cargo test -p linux-host sync_primitives`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `sync_primitives.rs`**

  - `CriticalSectionLayout` memakai `lock_count: i32` (`-1` = unlocked, `0` = locked uncontended, `>0` = contended) dan `owning_thread: u64` (`tid`) sesuai ABI `RTL_CRITICAL_SECTION` 40B; seluruh akses atomik dilakukan via `AtomicI32::from_ptr` (tanpa UB).
  - `SrwLockLayout` (8B): word rendah `state: u32` (`EXCLUSIVE_BIT = 0x8000_0000`, `WAITING_BIT = 0x4000_0000`, reader count di `0x3FFF_FFFF`), word tinggi `wait_gen: u32` (`fetch_add(1)` saat unlock membangunkan waiter).
  - `ConditionVariableLayout` (8B): word rendah `sequence: u32`, word tinggi `waiters: u32`; `sleep_srw` menyimpan `seq`, menaikkan `waiters`, melepas `srw`, menunggu `sys_futex_wait(&sequence, seq, timeout_ns)`, menurunkan `waiters`, lalu selalu meng-acquire kembali `srw` sesuai `mode`.

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**

  Run: `cargo test -p linux-host sync_primitives && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/sync_primitives.rs crates/linux-host/src/lib.rs
  git commit -m "feat(linux-host): add futex-backed FutexLock, CriticalSection, SRWLock, and ConditionVariable"
  ```

---

### Task 4: Per-Thread `ThreadContext` (`gs:[0x30]`), `ModuleLoader` TLS Snapshot, & `thread_manager.rs`

**Files:**
- Modify: `crates/linux-host/src/thread_context.rs`
- Modify: `crates/linux-host/src/module_loader.rs`
- Create: `crates/linux-host/src/thread_manager.rs`
- Modify: `crates/linux-host/src/lib.rs`

**Interfaces:**
- Consumes: `ThreadId`, `ThreadObjectId`, `NtSyncObjectId`, `LinuxNtSyncDevice`, `sys_clone_thread`, `sys_exit_thread`, `sys_futex_wait`, `sys_mmap`/`sys_mprotect`/`sys_munmap`.
- Produces:
  - `thread_context.rs`:
    - Tambah `const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, thread_local_storage_pointer) == 0x58);`.
    - `#[repr(C)] struct HostTebPage { teb: ThreadEnvironmentBlock, host_context_ptr: u64 }` (dipetakan di halaman `TEB_PAGE_SIZE = 0x2000` dengan `const` assert `size_of::<HostTebPage>() <= TEB_PAGE_SIZE`).
    - `pub fn set_host_context_ptr(&mut self, ctx_ptr: *mut ThreadContext);`
    - `pub fn current_thread_context() -> Option<*mut ThreadContext>;` (membaca `gs:[0x30]` lalu tail `host_context_ptr` — menjaga strict provenance dengan `with_exposed_provenance_mut`).
    - `pub fn peb_image_base(&self) -> u64;`
    - `pub fn teb_thread_id(&self) -> u32;`
    - `pub fn refresh_thread_id(&mut self);`
  - `module_loader.rs`:
    - `pub struct StaticTlsTemplate { pub slot: u32, pub data: Vec<u8>, pub zero_fill: usize }`
    - `pub fn snapshot_tls_templates(&self) -> Vec<StaticTlsTemplate>;`
    - `pub fn take_thread_callbacks(&self, reason: DllCallReason) -> SmallVec<[PendingModuleCallback; 16]>;` (mengambil TLS callbacks + `DllMain` untuk seluruh modul berstatus `Attached`).
  - `thread_manager.rs`:
    - `pub type GuestThreadStart = extern "win64" fn(*mut u8) -> u32;`
    - `pub struct ThreadControlBlock` (dialokasikan via `MmapAllocator`, ref-counted `AtomicU32`):
      - `id: ThreadObjectId`, `tid: AtomicU32`, `exit_code: AtomicU32`, `done_event: NtSyncObjectId`, `child_tid_futex: AtomicU32` (dipakai kernel `CLONE_CHILD_CLEARTID`), `stack_base: NonNull<u8>`, `stack_total_len: NonZeroUsize`, `ref_count: AtomicU32`, `has_exited: AtomicBool`.
      - `pub const STILL_ACTIVE: u32 = 259;`
      - `pub fn done_event(&self) -> NtSyncObjectId;`
      - `pub fn thread_id(&self) -> ThreadId;`
      - `pub fn exit_code(&self) -> u32;` (mengembalikan `STILL_ACTIVE` bila belum selesai).
      - `pub fn retain(&self);`
      - `pub fn release(&self, device_fd_close: impl FnOnce(NtSyncObjectId));` *(bila `ref_count == 0`, wajib tunggu `child_tid_futex == 0` sebelum `sys_munmap(stack_base, stack_total_len)` — Review Focus #2!)*
    - `pub struct ThreadManager` (`new`, `register`, `get_cb`, `duplicate_ref`, `release_ref`, `reap_all` saat shutdown).
    - `pub fn spawn_guest_thread(device_fd: FileDescriptor, peb_image_base: u64, tls_templates: Vec<StaticTlsTemplate>, stack_size_bytes: usize, start_routine: GuestThreadStart, parameter: *mut u8, callbacks_provider: fn(DllCallReason) -> SmallVec<[PendingModuleCallback; 16]>, exit_hook: extern "C" fn(u32) -> !) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError>;` — alokasi stack `mmap` + guard page `PROT_NONE` di batas bawah.

- [ ] **Step 1: Tulis unit test gagal (RED) di `thread_context.rs` dan `thread_manager.rs`**

  - `thread_context_exposes_self_via_gs_0x30_and_asserts_tls_0x58_offset` *(Review Focus #5)*.
  - `thread_manager_spawn_runs_isolated_teb_static_tls_and_signals_done_event` *(Review Focus #2 & #5)*: jalankan 2 thread paralel yang masing-masing menulis nilai berbeda ke slot Static TLS `gs:[0x58][0]` dan `last_error_value`, tunggu keduanya lewat `LinuxNtSyncDevice::wait_multiple_raw(..., WaitMode::All, 5000)`, lalu verifikasi exit code, `tid` berbeda, dan `release` bebas crash/leak.
  - `thread_manager_early_close_handle_does_not_unmap_running_stack` *(Review Focus #2)*: lepaskan handle saat thread masih tidur 10 ms lalu pastikan proses tidak segfault dan `reap_all` membersihkan dengan rapi.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan (RED)**

  Run: `cargo test -p linux-host thread_context && cargo test -p linux-host thread_manager`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `thread_context.rs`, `module_loader.rs`, dan `thread_manager.rs`**

  - `sys_mmap` stack berukuran `max(requested, 1 MiB)` + `PAGE_SIZE` guard page; `sys_mprotect(stack_base, PAGE_SIZE, PROT_NONE)`.
  - Pada child trampoline `extern "C" fn child_entry(ctx_ptr: *mut u8) -> !`:
    1. Ambil ownership `ChildBootstrap` (berisi `Box`-equivalent `ThreadContext`, `control_block`, `start_routine`, `parameter`, `callbacks_provider`, `exit_hook`).
    2. Pasang `set_host_context_ptr` + `install_gs()`.
    3. Perbarui `teb.thread_id = sys_gettid()` dan `control_block.tid.store(tid, Release)`.
    4. Jalankan `execute_pending_callbacks(&callbacks_provider(DllCallReason::ThreadAttach))` (`callbacks_provider` hanya mengunci `SharedRuntimeState` singkat untuk snapshot callback lalu melepas lock sebelum eksekusi).
    5. Panggil `let code = start_routine(parameter);`.
    6. Panggil `exit_hook(code)` (menjalankan `THREAD_DETACH`, destructor FLS, menyimpan `exit_code`, `set_event_raw(done_event)`, `reset_gs()`, drop `ThreadContext`, release `ref_count` milik thread itu sendiri — **tidak** me-`munmap` stack sendiri, karena kernel `CLONE_CHILD_CLEARTID` membangunkan reaper/waiter saat `sys_exit_thread(0)` selesai).
  - Pastikan `snapshot_tls_templates` membaca `raw_bytes` dari `LoadedImageData` (simpan salinan `tls_template: SmallVec<[u8; 64]>` dan `tls_zero_fill: usize` + `tls_slot: Option<u32>` saat modul dimuat di `module_loader.rs`).

- [ ] **Step 4: Verifikasi test & Clippy (GREEN)**

  Run: `cargo test -p linux-host thread_context && cargo test -p linux-host thread_manager && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/thread_context.rs crates/linux-host/src/module_loader.rs crates/linux-host/src/thread_manager.rs crates/linux-host/src/lib.rs
  git commit -m "feat(linux-host): add per-thread HostTebPage, Static TLS snapshots, and clone-based ThreadManager"
  ```

---

### Task 5: Migrasi `FutexLock<SharedRuntimeState>`, `VirtualMemoryTracker`, & 29 Handler Win64 Wave 1B

**Files:**
- Modify: `crates/linux-host/src/win64_api.rs`
- Modify: `crates/linux-host/src/msvcrt_api.rs`
- Modify: `crates/linux-host/src/image_loader.rs`

**Interfaces:**
- Consumes: Task 1–4 (`VirtualMemoryTracker`, `LinuxNtSyncDevice::*_raw`, `sync_primitives::*`, `thread_manager::*`, `current_thread_context`).
- Produces:
  - `win64_api.rs`:
    - `ACTIVE_SHARED_RUNTIME: AtomicPtr<FutexLock<SharedRuntimeState>>` (lock hanya dipegang sebentar saat membaca/memutasi tabel bersama; **dilepas sebelum seluruh blocking wait, I/O konsol/file, dan callback guest**!).
    - `with_shared_runtime<R>(f: impl FnOnce(&mut SharedRuntimeState) -> R) -> Option<R>`
    - `with_current_thread<R>(f: impl FnOnce(&mut ThreadContext) -> R) -> Option<R>` (membaca `gs:[0x30]` via `current_thread_context()`, tanpa menyentuh `FutexLock`!).
    - `SharedRuntimeState` memiliki `virtual_memory: VirtualMemoryTracker`, `thread_manager: ThreadManager`, `ntsync: LinuxNtSyncDevice`, `handles: HandleTable`, `module_loader: ModuleLoader`, `heap_blocks`, `crt_allocs`, `crt_files`, `allocator`.
    - `resolve_kernel32_symbol` & `handler_address` mencakup seluruh 98 simbol `WAVE_ONE_B_SYMBOLS` (termasuk `CreateThread`, `ExitThread`, `GetExitCodeThread`, `GetThreadId`, `GetCurrentThread`, `GetCurrentProcess`, `DuplicateHandle`, `CreateEventA`, `CreateMutexW`, `ReleaseMutex`, `CreateSemaphoreA`, `CreateSemaphoreW`, `ReleaseSemaphore`, `WaitForMultipleObjects`, `InitializeCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection`, `DeleteCriticalSection`, `InitializeSRWLock`, `AcquireSRWLockExclusive`, `ReleaseSRWLockExclusive`, `AcquireSRWLockShared`, `ReleaseSRWLockShared`, `InitializeConditionVariable`, `SleepConditionVariableSRW`, `WakeConditionVariable`, `WakeAllConditionVariable`, `VirtualProtect`, `VirtualQuery`).
  - `image_loader.rs`:
    - `inspect_executable` memakai `SymbolRegistry::wave_one_b()`.
    - `load_and_run_executable` membungkus `SharedRuntimeState` dalam `FutexLock`, memasang `ActiveRuntimeGuard`, memasang `host_context_ptr` pada `ThreadContext` utama, dan memastikan `shutdown_gracefully` berjalan di luar lock.

- [ ] **Step 1: Tulis unit test gagal (RED) di `win64_api.rs`**

  - `win64_api_handler_address_covers_all_ninety_eight_wave_one_b_symbols_uniquely` (memakai `Vec<VirtualAddress>`).
  - `win64_api_virtual_alloc_protect_query_decommit_release_round_trip` *(Review Focus #4)*.
  - `win64_api_duplicate_handle_for_event_and_pseudo_thread_has_independent_lifetime` *(Review Focus #3)*.
  - `win64_api_wait_for_single_and_multiple_do_not_deadlock_while_worker_signals` *(Review Focus #1)*.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan (RED)**

  Run: `cargo test -p linux-host win64_api`
  Expected: FAIL.

- [ ] **Step 3: Refactor `win64_api.rs`, `msvcrt_api.rs`, `image_loader.rs` dan implementasikan 29 handler Wave 1B**

  - Pastikan seluruh fungsi `Tls*`, `Fls*`, `GetLastError`, `SetLastError` mengakses `with_current_thread` langsung (lock-free, terisolasi per thread).
  - Pada `WaitForSingleObject` dan `WaitForMultipleObjects`: ambil `device_fd` dan daftar `NtSyncObjectId` (resolve `NtSyncEvent`/`NtSyncMutex`/`NtSyncSemaphore`/`Thread` → `cb.done_event()`) di dalam `with_shared_runtime`, **lepaskan lock**, lalu panggil `LinuxNtSyncDevice::wait_single_raw` / `wait_multiple_raw`.
  - Pada `Sleep`: panggil `sys_nanosleep` di luar lock.
  - Pada `GetCurrentProcess`: kembalikan `Handle::CURRENT_PROCESS.0` (`u64::MAX`).
  - Pada `GetCurrentThread`: kembalikan `0xFFFF_FFFF_FFFF_FFFE` (`(HANDLE)-2`).
  - Pada `DuplicateHandle`: bila source adalah pseudo-handle `CURRENT_THREAD`, buat/retain `ThreadControlBlock` (atau duplikat fd untuk `NtSync*` dan `File` via `sys_dup`); selalu cek `target_handle_out` non-null sebelum menulis.
  - Pada `VirtualAlloc`/`VirtualFree`/`VirtualProtect`/`VirtualQuery`: sinkronkan `SharedRuntimeState::virtual_memory` (`VirtualMemoryTracker`) dengan `sys_mmap`/`sys_mprotect`/`sys_munmap`. Catatan `MEM_RESERVE` (0x2000) memetakan `PROT_NONE`; `MEM_COMMIT` (0x1000) memanggil `sys_mprotect` ke proteksi target (atau `sys_mmap` bila `address == null` atau `MEM_RESERVE | MEM_COMMIT`).
  - Pada `VirtualQuery`: tulis `MemoryBasicInformation` (48B) bila `buffer_len >= 48` dan kembalikan `48` (bila gagal kembalikan `0` + `SetLastError`).
  - Pada `CreateThread`: alokasikan via `spawn_guest_thread`, simpan ke `ThreadManager` + `HandleTable`, isi `thread_id_out` bila non-null, dan kembalikan `Handle`.
  - Pada `ExitThread`: jalankan `THREAD_DETACH` + destructor FLS di luar lock, simpan `exit_code`, panggil `set_event_raw(done_event)`, reset `GS`, drop `ThreadContext`, release refcount milik thread, lalu `sys_exit_thread(0)`.
  - Pada `msvcrt_api.rs`: ganti seluruh `with_active_runtime` dengan `with_shared_runtime` dan `with_current_thread`.

- [ ] **Step 4: Verifikasi seluruh test workspace, Miri, dan Clippy (GREEN)**

  Run: `cargo test --workspace && cargo +nightly miri test -p portable-executable -p windows-runtime && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS, 0 UB, 0 warning.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/win64_api.rs crates/linux-host/src/msvcrt_api.rs crates/linux-host/src/image_loader.rs
  git commit -m "feat(linux-host): migrate runtime state to FutexLock, wire VirtualMemoryTracker, and add 29 Wave 1B handlers"
  ```

---

### Task 6: Fixture PE64 `threads_sync_vm_test.exe`, E2E Tests, & Audit DXVK Delta

**Files:**
- Modify: `fixtures/windows-m1/kernel32_m1.def`
- Create: `fixtures/windows-m1/threads_sync_vm_test.c`
- Modify: `fixtures/windows-m1/build_fixtures.sh`
- Modify: `crates/executable-runner/tests/end_to_end.rs`

**Interfaces:**
- Consumes: seluruh 98 simbol `WAVE_ONE_B_SYMBOLS` via `win64-runner`.
- Produces: fixture `fixtures/windows-m1/build/threads_sync_vm_test.exe` + bukti E2E dan delta `ready/missing` pada DXVK `dxgi.dll`/`d3d11.dll`.

- [ ] **Step 1: Tambahkan 29 ekspor ke `kernel32_m1.def`, tulis `threads_sync_vm_test.c`, dan perbarui `build_fixtures.sh`**

  `threads_sync_vm_test.c` wajib menguji seluruh jalur Wave 1B secara deterministik (dan mencetak penanda `PASS` per sub-uji lalu `exit(0)`):
  1. `CreateThread` paralel (2 worker): tiap worker punya `GetCurrentThreadId()` berbeda, `TlsAlloc`/`TlsSetValue`/`TlsGetValue` & `SetLastError`/`GetLastError` terisolasi *(Review Focus #5)*, lalu di-wait dengan `WaitForMultipleObjects(..., TRUE, 5000)` (`WAIT_ALL`) dan dicek `GetExitCodeThread`.
  2. `CreateEventA` + `CreateMutexW`/`ReleaseMutex` + `CreateSemaphoreA`/`CreateSemaphoreW`/`ReleaseSemaphore` + `WaitForMultipleObjects(..., FALSE, 5000)` (`WAIT_ANY`).
  3. `DuplicateHandle` terhadap event dan verifikasi kedua handle independen (tutup satu, handle duplikat tetap signaled) *(Review Focus #3)*.
  4. `CriticalSection` (2 thread melakukan inkremen bersama + recursive enter/leave).
  5. `SRWLock` + `ConditionVariable` (producer-consumer nyata antar 2 thread + timeout `SleepConditionVariableSRW` 5 ms mengembalikan 0) *(Review Focus #1 & #4)*.
  6. `VirtualAlloc(MEM_RESERVE)` → `VirtualQuery(MEM_RESERVE)` → `VirtualAlloc(MEM_COMMIT)` → tulis & baca data → `VirtualProtect(PAGE_READONLY)` → `VirtualQuery(PAGE_READONLY)` → `VirtualFree(MEM_DECOMMIT)` → `VirtualFree(MEM_RELEASE)` *(Review Focus #4)*.
  7. `GetCurrentProcess`, `GetCurrentThread`, `GetThreadId`, dan `ExitThread` dari salah satu worker.

- [ ] **Step 2: Tambahkan integration test di `crates/executable-runner/tests/end_to_end.rs`**

  - `wave_one_b_threads_sync_vm_fixture_succeeds` (menjalankan `win64-runner run threads_sync_vm_test.exe`, assert exit `0`, cek seluruh baris `PASS`).
  - `wave_one_b_threads_sync_vm_trace_reports_key_symbols` (`--trace-symbols`, cek `[CALL] kernel32.dll!CreateThread`, `WaitForMultipleObjects`, `VirtualProtect`, `VirtualQuery`).

- [ ] **Step 3: Bangun fixture dan jalankan seluruh gerbang verifikasi Wave 1B**

  Run:
  ```bash
  bash fixtures/windows-m1/build_fixtures.sh && \
  cargo test --workspace && \
  cargo +nightly miri test -p portable-executable -p windows-runtime && \
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  Expected: seluruh test PASS, 0 UB/leak Miri, 0 warning Clippy.

- [ ] **Step 4: Jalankan audit statis `AGENTS.md`, cek binary statis `win64-runner`, dan ukur delta `inspect` DXVK**

  Run:
  ```bash
  cargo build --release -p executable-runner && \
  file target/release/win64-runner && \
  ls -lh target/release/win64-runner && \
  ./target/release/win64-runner inspect /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/dxgi.dll | tail -n 5 && \
  ./target/release/win64-runner inspect /home/budicuy/Faugus/stella-sora/drive_c/windows/system32/d3d11.dll | tail -n 5
  ```
  Expected: ELF64 x86-64 statis bebas `libc`/`ld-linux`, nol `#[allow(...)]`/`.unwrap()`/`.expect()`/`dolphin`/`shadow` di luar header copyright, dan kenaikan jumlah simbol `ready` dibanding Wave 1A (`50` pada `dxgi.dll`, `52` pada `d3d11.dll`).

- [ ] **Step 5: Commit**

  ```bash
  git add fixtures/windows-m1/kernel32_m1.def fixtures/windows-m1/threads_sync_vm_test.c fixtures/windows-m1/build_fixtures.sh crates/executable-runner/tests/end_to_end.rs
  git commit -m "test(m1-wave1b): add threads_sync_vm_test PE64 fixture and end-to-end verification"
  ```

---

## Kriteria Selesai Wave 1B
- Seluruh 6 task selesai, terverifikasi hijau, dan di-commit rapi di `main` (`Dolphin-Shadow`).
- Seluruh test M0, Wave 1A, dan Wave 1B lulus; Miri 0 UB; Clippy `-D warnings` 0 warning; audit statis `AGENTS.md` bersih.
- `win64-runner` tetap `#![no_std]` statis murni tanpa `libc`/`libstd`.
- Delta kesiapan DXVK `dxgi.dll` dan `d3d11.dll` tercatat untuk transisi ke **Wave 1C** (SEH / `.pdata` unwind ramping & audit DXVK akhir M1).
