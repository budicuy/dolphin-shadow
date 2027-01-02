# Wave 3: Reduksi `unsafe` & Optimasi Memori — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menghapus 100% `static mut` (14 → 0) dan `Box::into_raw`/`Box::from_raw` worker thread (7 file → 0 via RAII `spawn_typed_worker<T>`), memperluas `guest_mem` dengan primitive typed unaligned-safe & memigrasikan >=85% operasi raw pointer di 16 file prioritas, memusatkan seluruh `dlsym` cast ke `DynamicLibrary::symbol_as` + 0 `transmute` non-fn-pointer, serta menutup 3 leak tabel GDI/User32, membatasi `PREMUL_SCRATCH`, memakai `SmallVec` di `dwrite/truetype/{cff,glyf}.rs`, dan mengamankan indeks piksel `overlay_ipc/consumer.rs`.

**Architecture:** Eksekusi berjalan bottom-up dalam 4 pilar terisolasi di `.worktrees/wave-3` (`feat/wave-3-unsafe-reduction-memory-opt`, bercabang dari `feat/wave-2-pruning-reusable-helpers @ 87978e5`): (1) eliminasi `static mut` berbasis `AtomicPtr`/`SyncConstPtr`/`SyncStandardIob` dan per-thread `ThreadContext.crt_tm_buf`; (2) abstraksi RAII `spawn_typed_worker<T>` + cleanup `OleTlsData` pada `ThreadContext::drop`; (3) perluasan `guest_mem` (slice borrow khusus `u8`, primitive unaligned-safe untuk `T: Copy`), migrasi 16 file prioritas, serta `DynamicLibrary::symbol_as` & serialisasi LE eksplisit `OverlayInputEvent`; lalu (4) perbaikan 3 kebocoran tabel GDI/User32 tanpa nested lock, pembatasan `PREMUL_SCRATCH`, `SmallVec` inline-first di rasterizer TrueType/CFF, dan pengecekan batas piksel `read_volatile` di `overlay_ipc/consumer.rs`.

**Tech Stack:** Rust 2024 (`#![no_std]` pada 4 crate inti + `std` di `wayland-runner`), `smallvec 1.16.7` (tanpa fitur `const_generics`: gunakan panjang array standar `8`/`16`/`32`/`64`/`128`/`256`), `portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`, `wayland-runner`, `cargo clippy`, `cargo +nightly miri test`, `mold`.

**Spec:** `docs/superpowers/specs/2027-01-02-unsafe-reduction-memory-opt-design.md`

**Working Branch / Worktree:** `.worktrees/wave-3` (`feat/wave-3-unsafe-reduction-memory-opt`, bercabang dari `feat/wave-2-pruning-reusable-helpers @ 87978e5`).

## Global Constraints

- Header wajib baris 1 pada setiap file `.rs`: `// Copyright (c) budicuy by dolphin developer 2026`.
- Lint ketat tanpa pengecualian: zero `#[allow(...)]`, zero `#![allow(...)]`, zero `.unwrap()`, zero `.expect()`, `warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`.
- 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) wajib `#![no_std]` pada target non-test; `portable-executable` dan `windows-runtime` wajib tetap **0 `unsafe`** dan lulus `cargo +nightly miri test`.
- Setiap helper yang men-deref raw pointer dari guest **wajib** tetap `pub unsafe fn` dengan bagian `# Safety` akurat (dilarang membuat fake-safe wrapper dan dilarang menggabungkan blok `unsafe` secara artifisial).
- Setiap item publik & fungsi internal non-trivial memiliki doc comment ala Linux kernel-doc (`/// nama - Ringkasan.`, `# Parameters`, `# Returns`, `# Errors`, `# Safety`, `# Context`); setiap blok `unsafe` memiliki komentar `// SAFETY:` konkret.
- Batas ukuran file: soft target `<= 600` baris, hard cap `<= 1.000` baris produksi non-test dan `<= 1.200` total untuk semua file yang disentuh (perhatian khusus: `msvcrt/memory_io.rs` saat ini 986 baris, `ntdll/mod.rs` 943 baris, `oleaut32.rs` 933 baris, `ws2_32/socket.rs` 926 baris, `user32/message_pump.rs` 905 baris, `runtime/thread/context.rs` 896 baris — jaga tetap `<= 1.000` baris produksi).
- **TIDAK** menambahkan `madvise(MADV_DONTNEED)` pada slab `ProcessHeap`, **TIDAK** mengubah alamat stabil `CertContextAlloc`/`CertChainAlloc` di `crypt32/cert_store.rs`, dan **TIDAK** memunculkan label historis `wave*`/`m1..m9`/`phase*`/`dolphin`/`shadow` (di luar pengecualian resmi `AGENTS.md`) maupun path `/home/budicuy/` di dalam `crates/`.
- Prefix nyata `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` dan shader cache GPU dilarang dihapus; uji live memakai prefix sementara `/tmp/wave3_*` dan menyertakan `DXVK_HUD` pada uji DX11.

## Review Focus

1. **Race inisialisasi `ensure_argv_initialized` & isolasi per-thread `localtime`/`gmtime` (`ucrt_startup_math.rs`, `context.rs`):** Dua thread memanggil `__p___argv()`/`__p__pgmptr()` serentak tidak boleh membaca array argv yang masih setengah terisi (wajib CAS 3-state `UNINIT=0 → INITING=1 → READY=2`), dan dua thread memanggil `_localtime64` bersamaan dengan timestamp berbeda tidak boleh saling menimpa buffer `struct tm` — **dipaku di Task 1**.
2. **Ownership payload & handle pada kegagalan `spawn_typed_worker` + thread keluar tanpa `CoUninitialize` (`worker.rs`, `ole_tls.rs`, `context.rs`):** Bila spawn thread gagal, payload wajib di-drop tepat 1 kali (0 leak, 0 double-free), handle `SpawnedWorker` otomatis ditutup saat `Drop` jika tidak diambil lewat `into_raw_handle()`, dan `ThreadContext::drop` wajib membebaskan `Box<OleTlsData>` bila guest tidak pernah memanggil `CoUninitialize` — **dipaku di Task 2**.
3. **Soundness pointer unaligned, `len == 0` dengan `null`, & overflow `len * size_of::<T>()` (`guest_mem.rs`):** `guest_bytes(null, 0)` mengembalikan `Some(&[])`, `guest_bytes(null, 1)` & `len > isize::MAX` mengembalikan `None`; `read_opt`/`write_opt`/`copy_to_guest`/`copy_from_guest` aman pada alamat byte offset ganjil dan menolak overflow perkalian kapasitas — **dipaku di Task 3**.
4. **Paritas wire-format `OverlayInputEvent` 48 byte bertanda negatif & penolakan simbol rusak di `DynamicLibrary::symbol_as` (`overlay_ipc/mod.rs`, `ffi.rs`):** Koordinat `x`/`y` negatif dan `v_delta_120`/`h_delta_120` negatif harus round-trip byte-for-byte little-endian identik tanpa `transmute`, slice panjang `!= 48` ditolak `None`, dan `symbol_as` menolak simbol hilang atau ber-NUL interior — **dipaku di Task 6**.
5. **Lock-ordering `state_lock` vs `dc_clip_table`/`prop_store`, isolasi lintas-HWND saat cleanup, & overflow piksel `read_volatile` (`gdi32/`, `user32/`, `overlay_ipc/consumer.rs`):** `DestroyWindow`, `ReleaseDC`, dan eviksi `MAX_TRACKED_DCS` tidak boleh mengunci `dc_clip_table`/`prop_store` sambil memegang `state_lock` maupun menghapus entri milik HWND lain; koordinat ekstrem `i32::MIN`/`i32::MAX` atau SHM terpotong di `consumer.rs` wajib mengembalikan `None` tanpa overflow/OOB sambil mempertahankan `read_volatile` — **dipaku di Task 7 & Task 8**.

---

### File Structure Map

| File | Action | Responsibility |
|---|---|---|
| `crates/linux-host/src/runtime/thread/context.rs` | Modify | Tambah `crt_tm_buf: [i32; 9]` + `crt_tm_buf_mut_ptr()`, dan panggil `ole_tls::cleanup_reserved_for_ole` di `Drop` |
| `crates/linux-host/src/win32/msvcrt/ucrt_startup_math.rs` | Modify | Hapus 13 `static mut` (`AtomicPtr`, `SyncConstPtr`, CAS 3-state `ARGV_INIT`, TLS `crt_tm_buf` + fallback `FutexLock`) |
| `crates/linux-host/src/win32/msvcrt/{mod.rs, memory_io.rs, tests.rs}` | Modify | Ganti `static mut STANDARD_IOB` dengan `SyncStandardIob(UnsafeCell<[CrtFile; 3]>)`; unit test Pilar 1 |
| `crates/linux-host/src/runtime/thread/{worker.rs, mod.rs}` | Create/Modify | `SpawnedWorker`, `BoxedRawGuard<T>`, `spawn_typed_worker<T>` + unit test drop-counter sukses/gagal |
| `crates/linux-host/src/win32/{kernel32/{threadpool,timer_wait}.rs, ws2_32/reactor.rs, misc/winmm.rs}` & `ipc/named_pipe/{reactor,io,mod}.rs` | Modify | Hapus 100% `Box::into_raw`/`Box::from_raw` manual di 7 file worker |
| `crates/linux-host/src/win32/ole_tls.rs` | Modify | Tambah `pub(crate) fn cleanup_reserved_for_ole(raw: u64)` untuk `ThreadContext::drop` |
| `crates/linux-host/src/win32/guest_mem.rs` | Modify | Tambah 7 primitive typed unaligned-safe (`guest_bytes*`, `read_opt`, `write_opt`, `zero_opt`, `copy_*_guest`) + unit test |
| 9 file Batch 1 (`msvcrt/{ucrt_sdk_ext,ucrt_ext_io,convert_locale,ucrt_startup_math,ucrt_sdk_scanf}.rs`, `ntdll/{mod,process_info}.rs`, `ntoskrnl/{wdm_core,wdm_ps_mm}.rs`) | Modify | Migrasi operasi pointer mentah ke `guest_mem` |
| 7 file Batch 2 (`advapi32/registry_api.rs`, `shell/shlwapi_path_reg.rs`, `ws2_32/socket.rs`, `dwrite/font_face.rs`, `ole/oleaut32.rs`, `dinput8/device.rs`, `hid/mod.rs`) | Modify | Migrasi operasi pointer mentah ke `guest_mem` (target gabungan 16 file >= 85%) |
| `crates/wayland-runner/src/backend/process/ffi.rs` | Modify | Tambah `DynamicLibrary::symbol_as<F: Copy>(&self, name: &str) -> Result<F, String>` |
| 9 file pemanggil `DynamicLibrary::symbol` (`audio/{fallback,pipewire}.rs`, `input/xkb.rs`, `net_crypto/{authenticode,hooks}.rs`, `vulkan/bridge.rs`, `wayland/scale.rs`, `gdi32/canvas_font.rs`, `winhttp/transport.rs`) | Modify | Migrasikan seluruh 124 `dlsym` `transmute` ke `DynamicLibrary::symbol_as` |
| `crates/wayland-runner/src/win32/user32/overlay_ipc/mod.rs` | Modify | Ganti `transmute` `OverlayInputEvent <-> [u8; 48]` dengan serialisasi LE berbasis `windows_runtime::core::bytes` |
| `crates/wayland-runner/src/win32/gdi32/{mod.rs, stubs.rs, canvas_ops.rs, tests.rs}` & `user32/{window.rs, message_pump.rs, stubs.rs, tests/window_msg.rs}` | Modify | Tutup 3 leak (`font_table`, `dc_clip_table`, `prop_store`) tanpa nested lock + batasi `PREMUL_SCRATCH` |
| `crates/linux-host/src/win32/dwrite/truetype/{mod.rs, cff.rs, glyf.rs, rasterizer.rs, tests.rs}` & `dwrite/font_face.rs` | Modify | `ContourSegments = SmallVec<[OutlineSegment; 32]>` + `SmallVec` stack/points inline-first |
| `crates/wayland-runner/src/win32/user32/overlay_ipc/consumer.rs` | Modify | `checked_overlay_alpha_offset` (`checked_mul`/`checked_add`) + pertahankan `read_volatile` |

---

### Task 1: Pilar 1 — Eliminasi 100% `static mut` (14 → 0) & Isolasi `localtime`/`gmtime` Per-Thread

**Files:**
- Modify: `crates/linux-host/src/runtime/thread/context.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/ucrt_startup_math.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/mod.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/memory_io.rs:405-475`
- Modify: `crates/linux-host/src/win32/msvcrt/tests.rs`

**Interfaces:**
- Consumes: `crate::platform::sync::FutexLock`, `crate::runtime::thread::ThreadContext`
- Produces:
  - `ThreadContext::crt_tm_buf_mut_ptr(&mut self) -> *mut i32` (`crates/linux-host/src/runtime/thread/context.rs`)
  - `pub(super) struct SyncStandardIob` (`#[repr(transparent)]` pembungkus `UnsafeCell<[CrtFile; 3]>`, `pub(super) fn as_ptr(&self) -> *mut CrtFile`) di `crates/linux-host/src/win32/msvcrt/mod.rs`
  - Nol `static mut` di seluruh `crates/`

- [ ] **Step 1: Tulis 3 unit test gagal (RED) untuk Pilar 1 + Review Focus #1 di `crates/linux-host/src/win32/msvcrt/tests.rs`**

```rust
#[test]
fn ucrt_startup_argv_and_pgmptr_init_once_without_static_mut() {
    let p_argc = ucrt_startup_math::crt_p_argc();
    let p_argv = ucrt_startup_math::crt_p_argv();
    let p_wargv = ucrt_startup_math::crt_p_wargv();
    let p_pgm = ucrt_startup_math::crt_p_pgmptr();
    let p_wpgm = ucrt_startup_math::crt_p_wpgmptr();
    let p_env = ucrt_startup_math::crt_p_environ();
    let p_wenv = ucrt_startup_math::crt_p_wenviron();
    let errlist = ucrt_startup_math::crt_sys_errlist();
    assert!(!p_argc.is_null() && !p_argv.is_null() && !p_wargv.is_null());
    assert!(!p_pgm.is_null() && !p_wpgm.is_null() && !p_env.is_null() && !p_wenv.is_null());
    assert!(!errlist.is_null());
    // Pemanggilan berulang bersifat idempoten dan mengembalikan alamat slot stabil.
    assert_eq!(p_argv, ucrt_startup_math::crt_p_argv());
    assert_eq!(p_pgm, ucrt_startup_math::crt_p_pgmptr());
    assert_eq!(
        ucrt_startup_math::argv_init_state_for_test(),
        2,
        "ensure_argv_initialized must settle in READY state (2)"
    );
}

#[test]
fn ucrt_localtime_isolated_per_thread_without_data_race() {
    // Dua thread dengan ThreadContext masing-masing memanggil `_localtime64` pada timestamp berbeda.
    let t1 = std::thread::spawn(|| {
        let Ok(mut ctx) = crate::runtime::thread::ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) else {
            panic!("ThreadContext::allocate failed");
        };
        let self_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(self_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        let epoch_2020: i64 = 1_577_836_800; // 2020-01-01 00:00:00 UTC -> tm_year = 120
        let ptr = ucrt_startup_math::crt_gmtime64(&epoch_2020);
        assert_eq!(ptr, ctx.crt_tm_buf_mut_ptr());
        std::thread::sleep(std::time::Duration::from_millis(15));
        // SAFETY: `ptr` menunjuk `ctx.crt_tm_buf` milik thread ini (9 x i32).
        let tm_year = unsafe { ptr.add(5).read_unaligned() };
        assert_eq!(tm_year, 120);
        ptr.addr()
    });
    let t2 = std::thread::spawn(|| {
        let Ok(mut ctx) = crate::runtime::thread::ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) else {
            panic!("ThreadContext::allocate failed");
        };
        let self_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(self_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        let epoch_2026: i64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC -> tm_year = 126
        let ptr = ucrt_startup_math::crt_gmtime64(&epoch_2026);
        assert_eq!(ptr, ctx.crt_tm_buf_mut_ptr());
        std::thread::sleep(std::time::Duration::from_millis(15));
        // SAFETY: `ptr` menunjuk `ctx.crt_tm_buf` milik thread ini (9 x i32).
        let tm_year = unsafe { ptr.add(5).read_unaligned() };
        assert_eq!(tm_year, 126);
        ptr.addr()
    });
    let a1 = t1.join().unwrap_or_else(|_| panic!("t1 panicked"));
    let a2 = t2.join().unwrap_or_else(|_| panic!("t2 panicked"));
    assert_ne!(a1, a2, "per-thread struct tm buffers must be distinct");
}

#[test]
fn msvcrt_standard_iob_preserves_abi_stride_without_static_mut() {
    let base = msvcrt_iob_func();
    assert!(!base.is_null());
    let stride = core::mem::size_of::<CrtFile>();
    for idx in 0..3usize {
        let slot = ucrt::ucrt_acrt_iob_func(u32::try_from(idx).unwrap_or(0));
        assert_eq!(slot.addr(), base.addr() + idx * stride);
        assert_eq!(is_standard_iob(slot), Some(idx));
    }
    assert!(ucrt::ucrt_acrt_iob_func(3).is_null());
    assert_eq!(is_standard_iob(core::ptr::null_mut()), None);
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host -- win32::msvcrt::tests::ucrt_startup_argv_and_pgmptr ucrt_localtime_isolated msvcrt_standard_iob_preserves`
Expected: FAIL compile (`crt_tm_buf_mut_ptr` dan `argv_init_state_for_test` belum ada; akses visibilitas `pub(super)` belum dibuka).

- [ ] **Step 3: Implementasikan eliminasi 14 `static mut` & TLS `crt_tm_buf`**

1. Di `crates/linux-host/src/runtime/thread/context.rs`:
   - Tambah field `crt_tm_buf: [i32; 9]` di `ThreadContext` (inisialisasi `[0i32; 9]` di `allocate` dan `allocate_with_shared_peb`).
   - Tambah metode `pub fn crt_tm_buf_mut_ptr(&mut self) -> *mut i32 { self.crt_tm_buf.as_mut_ptr() }`.
2. Di `crates/linux-host/src/win32/msvcrt/ucrt_startup_math.rs`:
   - Ubah `pub(super)` pada fungsi `crt_p_argc`, `crt_p_argv`, `crt_p_wargv`, `crt_p_pgmptr`, `crt_p_wpgmptr`, `crt_p_environ`, `crt_p_wenviron`, `crt_sys_errlist`, `crt_gmtime64` yang diuji (atau `#[cfg(test)] pub(super)`).
   - Tambah compile-time ABI assertions: `const _: () = assert!(core::mem::size_of::<AtomicPtr<u8>>() == 8);` dan `const _: () = assert!(core::mem::size_of::<AtomicPtr<*mut u8>>() == 8);`.
   - Definisikan `#[repr(transparent)] struct SyncConstPtr(*const u8); unsafe impl Sync for SyncConstPtr {}` untuk `static SYS_ERRLIST_ARR: [SyncConstPtr; 1]`.
   - Ganti `CRT_TZNAME`, `EMPTY_CHAR_PTRS`, `EMPTY_WCHAR_PTRS`, `CRT_ARGV_ARR`, `CRT_WARGV_ARR` menjadi `[AtomicPtr<u8>; N]` / `[AtomicPtr<u16>; N]`.
   - Ganti `CRT_ENVIRON_PTR`, `CRT_WENVIRON_PTR`, `CRT_PGMPTR`, `CRT_WPGMPTR`, `CRT_ARGV_PTR`, `CRT_WARGV_PTR` menjadi `AtomicPtr<*mut u8>` / `AtomicPtr<*mut u16>` / `AtomicPtr<u8>` / `AtomicPtr<u16>`; kembalikan `.as_ptr()` dari fungsi `__p__*`.
   - Ganti `ARGV_INIT.swap(1, ...)` dengan CAS 3-state (`const ARGV_UNINIT: u32 = 0; const ARGV_INITING: u32 = 1; const ARGV_READY: u32 = 2;`): fast-path `if ARGV_INIT.load(Ordering::Acquire) == ARGV_READY { return; }`, CAS `UNINIT -> INITING`; jika thread lain sedang `INITING`, loop `core::hint::spin_loop()` hingga `ARGV_READY`; setelah pengisian `CRT_ARGV_ARR`/`CRT_WARGV_ARR`/`CRT_PGMPTR`/`CRT_WPGMPTR` selesai, `ARGV_INIT.store(ARGV_READY, Ordering::Release)`. Tambah `#[cfg(test)] pub(super) fn argv_init_state_for_test() -> u32 { ARGV_INIT.load(Ordering::Acquire) }`.
   - Hapus `CRT_TM_STATIC`: di `crt_gmtime64`, cek `ThreadContext::current_thread_context()`. Jika `Some(ctx)`, tulis `tm` ke `(*ctx).crt_tm_buf_mut_ptr()` dan kembalikan pointer tersebut. Jika `None`, pakai `static FALLBACK_TM_LOCK: FutexLock<()>` + `#[repr(transparent)] struct SyncTmCell(core::cell::UnsafeCell<[i32; 9]>); unsafe impl Sync for SyncTmCell {}` untuk menyalin `tm` secara aman.
3. Di `crates/linux-host/src/win32/msvcrt/mod.rs` & `memory_io.rs`:
   - Bungkus `STANDARD_IOB` ke `#[repr(transparent)] pub(super) struct SyncStandardIob(core::cell::UnsafeCell<[CrtFile; 3]>); unsafe impl Sync for SyncStandardIob {}` dengan `pub(super) fn as_ptr(&self) -> *mut CrtFile { self.0.get().cast::<CrtFile>() }`.
   - Perbarui `memory_io.rs:408` (`STANDARD_IOB.as_ptr().addr()`) dan `memory_io.rs:470` (`STANDARD_IOB.as_ptr()`).

- [ ] **Step 4: Verifikasi GREEN (0 `static mut` + Clippy + test `linux-host` + batas baris `memory_io.rs` & `context.rs`)**

Run: `(rg -n 'static mut' crates/ || echo "CLEAN: 0 static mut") && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -- win32::msvcrt && wc -l crates/linux-host/src/win32/msvcrt/{ucrt_startup_math,mod,memory_io}.rs crates/linux-host/src/runtime/thread/context.rs`
Expected: `CLEAN: 0 static mut`, 0 warning Clippy, seluruh test `win32::msvcrt` PASS, dan seluruh file `<= 1.000` baris produksi.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/runtime/thread/context.rs crates/linux-host/src/win32/msvcrt/
git commit -m "refactor(msvcrt): eliminate all 14 static mut and isolate localtime per ThreadContext"
```

---

### Task 2: Pilar 2 — RAII `spawn_typed_worker<T>`, Eliminasi `Box::into_raw`/`Box::from_raw` di 7 File Worker, & Audit `ole_tls`/`cert_store`

**Files:**
- Create: `crates/linux-host/src/runtime/thread/worker.rs`
- Modify: `crates/linux-host/src/runtime/thread/mod.rs`
- Modify: `crates/linux-host/src/runtime/thread/context.rs` (panggil `cleanup_reserved_for_ole` di `Drop`)
- Modify: `crates/linux-host/src/win32/ole_tls.rs`
- Modify: `crates/linux-host/src/win32/kernel32/threadpool.rs`
- Modify: `crates/linux-host/src/win32/kernel32/timer_wait.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/reactor.rs`
- Modify: `crates/linux-host/src/ipc/named_pipe/reactor.rs`
- Modify: `crates/linux-host/src/ipc/named_pipe/io.rs`
- Modify: `crates/linux-host/src/ipc/named_pipe/mod.rs`
- Modify: `crates/linux-host/src/win32/misc/winmm.rs`
- Audit (read-only / fix jika ditemukan leak): `crates/linux-host/src/win32/crypt32/cert_store.rs`

**Interfaces:**
- Consumes: `crate::win32::kernel32::{win64_create_thread, win64_close_handle}`, `windows_runtime::core::nt_types::Win32Error`
- Produces:
  - `pub(crate) struct SpawnedWorker` (`pub(crate) fn into_raw_handle(mut self) -> u64`, `pub(crate) fn detach(self)`, `impl Drop` yang memanggil `win64_close_handle` bila `handle != 0`)
  - `pub(crate) fn spawn_typed_worker<T: Send + 'static>(payload: T, entry: fn(T) -> u32) -> Result<SpawnedWorker, Win32Error>`
  - `pub(crate) fn cleanup_reserved_for_ole(raw: u64)` di `crates/linux-host/src/win32/ole_tls.rs`

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `spawn_typed_worker` & Review Focus #2 di `crates/linux-host/src/runtime/thread/worker.rs` dan `crates/linux-host/src/win32/ole_tls.rs`**

```rust
// crates/linux-host/src/runtime/thread/worker.rs (#[cfg(test)])
#[test]
fn spawn_typed_worker_drops_payload_on_spawn_error_and_transfers_on_success() {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    // 1. Jalur gagal: launcher mengembalikan handle 0 -> payload di-drop tepat 1 kali, 0 leak.
    let fail_drops = Arc::new(AtomicUsize::new(0));
    let err = spawn_typed_worker_with(
        DropCounter(Arc::clone(&fail_drops)),
        |_p| 0,
        |_entry, _param| 0,
    );
    assert_eq!(err.err(), Some(Win32Error::ERROR_NOT_ENOUGH_MEMORY));
    assert_eq!(fail_drops.load(Ordering::Acquire), 1);

    // 2. Jalur sukses: launcher menjalankan trampoline langsung -> payload ditransfer & di-drop tepat 1 kali.
    let ok_drops = Arc::new(AtomicUsize::new(0));
    let ran = Arc::new(AtomicUsize::new(0));
    let ran_clone = Arc::clone(&ran);
    let res = spawn_typed_worker_with(
        (DropCounter(Arc::clone(&ok_drops)), ran_clone),
        |(_dc, flag)| {
            flag.fetch_add(1, Ordering::AcqRel);
            7
        },
        |entry, param| {
            assert_eq!(entry(param), 7);
            0x42
        },
    );
    let Ok(worker) = res else {
        panic!("expected Ok(SpawnedWorker)");
    };
    assert_eq!(worker.into_raw_handle(), 0x42);
    assert_eq!(ran.load(Ordering::Acquire), 1);
    assert_eq!(ok_drops.load(Ordering::Acquire), 1);
}

// crates/linux-host/src/win32/ole_tls.rs (#[cfg(test)])
#[test]
fn ole_tls_thread_context_drop_frees_unclosed_apartment_without_leak() {
    let handle = std::thread::spawn(|| {
        let Ok(mut ctx) = crate::runtime::thread::ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) else {
            panic!("ThreadContext::allocate failed");
        };
        let self_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(self_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        assert_eq!(co_initialize_ex(0), S_OK);
        assert_ne!(ctx.get_reserved_for_ole(), 0);
        // Sengaja tidak memanggil `co_uninitialize()`: `Drop for ThreadContext` wajib membersihkan.
        drop(ctx);
    });
    assert!(handle.join().is_ok());
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host -- spawn_typed_worker_drops_payload ole_tls_thread_context_drop`
Expected: FAIL compile (`worker` module dan `cleanup_reserved_for_ole` belum ada).

- [ ] **Step 3: Implementasikan `worker.rs`, cleanup `ole_tls` di `ThreadContext::drop`, dan migrasikan 7 file worker**

1. Buat `crates/linux-host/src/runtime/thread/worker.rs` dan ekspor di `runtime/thread/mod.rs`:
   - Struct internal `WorkerEnvelope<T> { payload: T, entry: fn(T) -> u32 }` dan `BoxedRawGuard<T> { raw: *mut WorkerEnvelope<T> }` (`impl Drop` memanggil `Box::from_raw(self.raw)` jika non-null; `disarm(&mut self)` mengosongkan `self.raw` tepat saat spawn mengembalikan handle non-nol).
   - Satu trampoline generik `extern "win64" fn typed_worker_trampoline<T: Send + 'static>(raw: *mut u8) -> u32` yang merekonstruksi `Box::from_raw(raw.cast::<WorkerEnvelope<T>>())` lalu memanggil `(env.entry)(env.payload)`.
   - `fn spawn_typed_worker_with<T: Send + 'static, F>(payload: T, entry: fn(T) -> u32, launcher: F) -> Result<SpawnedWorker, Win32Error>` dimana `F: FnOnce(extern "win64" fn(*mut u8) -> u32, *mut u8) -> u64`.
   - `pub(crate) fn spawn_typed_worker<T: Send + 'static>(payload: T, entry: fn(T) -> u32) -> Result<SpawnedWorker, Win32Error>` memanggil `spawn_typed_worker_with` memakai `win64_create_thread(core::ptr::null_mut(), 0, Some(entry), param, 0, core::ptr::null_mut())`.
   - `SpawnedWorker`: `into_raw_handle(mut self) -> u64` menukar `handle` ke `0` lalu mengembalikan nilai lama; `detach(self)` memanggil `drop(self)`; `impl Drop` memanggil `let _ = win64_close_handle(self.handle)` bila `self.handle != 0`.
2. Migrasikan seluruh 7 file worker ke `spawn_typed_worker`:
   - `kernel32/threadpool.rs`: 4 titik spawn (`TpWorkDispatch`, `TpTimerDispatch`, 2× `TpWaitDispatch`) dan ubah `tp_work_worker`, `tp_timer_worker`, `tp_wait_worker`, `timer_worker_entry` menjadi fungsi Rust biasa `fn(Args) -> u32`.
   - `kernel32/timer_wait.rs`: `TimerWorkerArgs`, `WaitableTimerDispatch` (ubah `waitable_timer_worker` menjadi `fn(WaitableTimerDispatch) -> u32`).
   - `ws2_32/reactor.rs`: `SocketReactorWorkerArgs` (ubah `socket_reactor_worker` menjadi `fn(SocketReactorWorkerArgs) -> u32`; cek `existing` SEBELUM `spawn_typed_worker` sehingga tidak ada alokasi sia-sia maupun rollback manual).
   - `ipc/named_pipe/reactor.rs`: `PipeReactorWorkerArgs` (ubah `pipe_reactor_worker` menjadi `fn(PipeReactorWorkerArgs) -> u32`).
   - `ipc/named_pipe/io.rs` & `ipc/named_pipe/mod.rs`: `PendingAccept` memakai `spawn_typed_worker(PendingAccept { ... }, async_accept_worker)` dan `worker.into_raw_handle()` untuk `*pipe.active_accept_thread.lock() = Some(th);`.
   - `misc/winmm.rs`: `MmTimerStartArgs` memakai `spawn_typed_worker(args, mm_timer_thread_entry)` + `.detach()`.
3. Di `crates/linux-host/src/win32/ole_tls.rs` & `runtime/thread/context.rs`:
   - Tambah `pub(crate) fn cleanup_reserved_for_ole(raw: u64)` yang membebaskan `Box::from_raw(with_exposed_provenance_mut::<OleTlsData>(...))` bila `raw != 0`.
   - Di `ThreadContext::drop` (sebelum `sys_munmap(self.teb_mapping, ...)`), ambil `let ole_raw = self.get_reserved_for_ole(); if ole_raw != 0 { self.set_reserved_for_ole(0); crate::win32::ole_tls::cleanup_reserved_for_ole(ole_raw); }`.
4. Audit `crates/linux-host/src/win32/crypt32/cert_store.rs`: pastikan setiap `Box::into_raw` (`CertContextAlloc`, `CertChainAlloc`) memiliki pasangan `Box::from_raw` tunggal dengan refcount terlindungi `FutexLock` dan alamat stabil tetap dipertahankan (catat bila bersih atau perbaiki bila ada bug).

- [ ] **Step 4: Verifikasi GREEN (0 `Box::into_raw`/`Box::from_raw` di 7 file + Clippy + seluruh test `linux-host` & `executable-runner`)**

Run: `(rg -n 'Box::(into_raw|from_raw)' crates/linux-host/src/win32/kernel32/{threadpool,timer_wait}.rs crates/linux-host/src/win32/ws2_32/reactor.rs crates/linux-host/src/ipc/named_pipe/{reactor,io,mod}.rs crates/linux-host/src/win32/misc/winmm.rs || echo "CLEAN: 0 Box raw in 7 worker files") && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -p executable-runner`
Expected: `CLEAN: 0 Box raw in 7 worker files`, 0 warning Clippy, seluruh unit + E2E test PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/runtime/thread/ crates/linux-host/src/win32/ole_tls.rs crates/linux-host/src/win32/kernel32/ crates/linux-host/src/win32/ws2_32/reactor.rs crates/linux-host/src/ipc/named_pipe/ crates/linux-host/src/win32/misc/winmm.rs
git commit -m "refactor(thread): add RAII spawn_typed_worker<T>, remove worker Box raw ops, and free OleTlsData on ThreadContext drop"
```

---

### Task 3: Pilar 3a — Perluasan Typed `guest_mem.rs` (Unaligned-Safe & Sound)

**Files:**
- Modify: `crates/linux-host/src/win32/guest_mem.rs`

**Interfaces:**
- Consumes: `crates/linux-host/src/win32/guest_mem.rs` (Wave 2)
- Produces (seluruhnya `pub unsafe fn` dengan `# Safety` eksplisit di `linux_host::win32::guest_mem`):
  - `pub unsafe fn guest_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]>`
  - `pub unsafe fn guest_bytes_mut<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]>`
  - `pub unsafe fn read_opt<T: Copy>(ptr: *const T) -> Option<T>`
  - `pub unsafe fn write_opt<T>(ptr: *mut T, value: T) -> bool`
  - `pub unsafe fn zero_opt<T>(ptr: *mut T) -> bool`
  - `pub unsafe fn copy_to_guest<T: Copy>(dst: *mut T, dst_cap: usize, src: &[T]) -> usize`
  - `pub unsafe fn copy_from_guest<T: Copy>(src: *const T, dst: &mut [T]) -> bool`

- [ ] **Step 1: Tulis unit test gagal (RED) untuk 7 primitive baru + Review Focus #3 di `crates/linux-host/src/win32/guest_mem.rs`**

```rust
#[test]
fn guest_mem_typed_ops_reject_null_overflow_and_preserve_unaligned_values() {
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Pair {
        a: u32,
        b: u64,
    }

    // SAFETY: Seluruh pointer berasal dari buffer lokal valid atau null eksplisit.
    unsafe {
        // guest_bytes / guest_bytes_mut: null+0 => Some(&[]), null+nonzero => None, >isize::MAX => None.
        assert_eq!(guest_bytes(core::ptr::null(), 0), Some(&[][..]));
        assert_eq!(guest_bytes(core::ptr::null(), 1), None);
        assert_eq!(guest_bytes_mut(core::ptr::null_mut(), 0).as_deref(), Some(&[][..]));
        assert!(guest_bytes_mut(core::ptr::null_mut(), 1).is_none());
        let mut raw = [0u8; 40];
        assert_eq!(guest_bytes(raw.as_ptr(), (isize::MAX as usize) + 1), None);
        assert!(guest_bytes_mut(raw.as_mut_ptr(), (isize::MAX as usize) + 1).is_none());
        assert_eq!(guest_bytes(raw.as_ptr(), 4).map(<[u8]>::len), Some(4));

        // read_opt / write_opt / zero_opt pada offset ganjil (unaligned!).
        assert_eq!(read_opt::<u64>(core::ptr::null()), None);
        assert!(!write_opt::<u64>(core::ptr::null_mut(), 1));
        assert!(!zero_opt::<Pair>(core::ptr::null_mut()));
        let odd_pair_ptr = raw.as_mut_ptr().add(1).cast::<Pair>();
        let sample = Pair { a: 0x1122_3344, b: 0x5566_7788_99AA_BBCC };
        assert!(write_opt(odd_pair_ptr, sample));
        assert_eq!(read_opt(odd_pair_ptr), Some(sample));
        assert!(zero_opt(odd_pair_ptr));
        assert_eq!(read_opt(odd_pair_ptr), Some(Pair { a: 0, b: 0 }));

        // copy_to_guest / copy_from_guest pada offset ganjil + truncation + overflow.
        let src_vals = [0x0102_0304u32, 0x0506_0708u32, 0x090A_0B0Cu32];
        let odd_u32_ptr = raw.as_mut_ptr().add(3).cast::<u32>();
        assert_eq!(copy_to_guest(core::ptr::null_mut(), 3, &src_vals), 0);
        assert_eq!(copy_to_guest(odd_u32_ptr, 2, &src_vals), 2);
        let mut back = [0u32; 2];
        assert!(!copy_from_guest(core::ptr::null(), &mut back));
        assert!(copy_from_guest(core::ptr::null::<u32>(), &mut []));
        assert!(copy_from_guest(odd_u32_ptr, &mut back));
        assert_eq!(back, [0x0102_0304, 0x0506_0708]);
        // Overflow kapasitas (`dst_cap * size_of::<u32>()` melampaui `isize::MAX`) ditolak dengan aman.
        let huge_cap = (isize::MAX as usize / core::mem::size_of::<u32>()) + 1;
        assert_eq!(copy_to_guest(odd_u32_ptr, huge_cap, &src_vals), 0);
    }
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host -- win32::guest_mem`
Expected: FAIL compile (`cannot find function guest_bytes`, `read_opt`, dll.).

- [ ] **Step 3: Implementasikan 7 fungsi di `crates/linux-host/src/win32/guest_mem.rs`**

- `guest_bytes` / `guest_bytes_mut`: jika `len == 0` kembalikan `Some(&[])` / `Some(&mut [])`; jika `ptr.is_null() || len > isize::MAX as usize` kembalikan `None`; selain itu `core::slice::from_raw_parts(_mut)`.
- `read_opt<T: Copy>`: `if ptr.is_null() { None } else { Some(unsafe { ptr.read_unaligned() }) }`.
- `write_opt<T>`: `if ptr.is_null() { false } else { unsafe { ptr.write_unaligned(value) }; true }`.
- `zero_opt<T>`: `if ptr.is_null() { false } else { unsafe { core::ptr::write_bytes(ptr.cast::<u8>(), 0, core::mem::size_of::<T>()) }; true }`.
- `copy_to_guest<T: Copy>`: cek `dst.is_null()`; cek `dst_cap.checked_mul(size_of::<T>()).is_none_or(|b| b > isize::MAX as usize)` → return `0`; `let count = src.len().min(dst_cap);` jika `count == 0` return `0`; hitung `byte_len = count.checked_mul(size_of::<T>())?` lalu `core::ptr::copy_nonoverlapping(src.as_ptr().cast::<u8>(), dst.cast::<u8>(), byte_len)` (level byte agar 100% bebas UB alignment walau `dst` unaligned!).
- `copy_from_guest<T: Copy>`: jika `dst.is_empty()` return `true`; jika `src.is_null()` return `false`; hitung `byte_len = dst.len().checked_mul(size_of::<T>())` dan cek `<= isize::MAX as usize`; salin level byte `core::ptr::copy_nonoverlapping(src.cast::<u8>(), dst.as_mut_ptr().cast::<u8>(), byte_len)`.

- [ ] **Step 4: Verifikasi GREEN**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -- win32::guest_mem && wc -l crates/linux-host/src/win32/guest_mem.rs`
Expected: 0 warning Clippy, seluruh test `guest_mem` PASS, ukuran `guest_mem.rs <= 750` baris.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/win32/guest_mem.rs
git commit -m "feat(guest-mem): add unaligned-safe and overflow-checked typed guest memory primitives"
```

---

### Task 4: Pilar 3b — Migrasi `guest_mem` Batch 1 (9 File `linux-host`: `msvcrt` 5 + `ntdll` 2 + `ntoskrnl` 2)

**Files:**
- Modify: `crates/linux-host/src/win32/msvcrt/ucrt_sdk_ext.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/ucrt_ext_io.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/convert_locale.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/ucrt_startup_math.rs`
- Modify: `crates/linux-host/src/win32/msvcrt/ucrt_sdk_scanf.rs`
- Modify: `crates/linux-host/src/win32/ntdll/mod.rs`
- Modify: `crates/linux-host/src/win32/ntdll/process_info.rs`
- Modify: `crates/linux-host/src/win32/ntoskrnl/wdm_core.rs`
- Modify: `crates/linux-host/src/win32/ntoskrnl/wdm_ps_mm.rs`

**Interfaces:**
- Consumes: `crate::win32::guest_mem::{guest_bytes, guest_bytes_mut, read_opt, write_opt, zero_opt, copy_to_guest, copy_from_guest, write_out_u32, write_out_u64}` (Task 3)
- Produces: >= 85% eliminasi operasi raw pointer langsung pada 9 file Batch 1 (dari baseline 349 op → <= 52 op).

- [ ] **Step 1: Catat baseline operasi raw pointer pada 9 file Batch 1**

Run: `for f in crates/linux-host/src/win32/msvcrt/{ucrt_sdk_ext,ucrt_ext_io,convert_locale,ucrt_startup_math,ucrt_sdk_scanf}.rs crates/linux-host/src/win32/ntdll/{mod,process_info}.rs crates/linux-host/src/win32/ntoskrnl/{wdm_core,wdm_ps_mm}.rs; do printf "%4d %s\n" "$(rg -c 'read_unaligned|write_unaligned|copy_nonoverlapping|from_raw_parts|\.read\(\)|\.write\(' "$f" || echo 0)" "$f"; done`
Expected: Total awal ~349 (pasca Task 1).

- [ ] **Step 2: Migrasikan 9 file Batch 1 ke primitive `guest_mem`**

- Ganti pola `if !ptr.is_null() { unsafe { ptr.write_unaligned(v) }; }` → `unsafe { guest_mem::write_opt(ptr, v) }` / `write_out_u32` / `write_out_u64`.
- Ganti pembacaan scalar/struct berulang (`unsafe { ptr.read_unaligned() }`, `if ptr.is_null() { ... }`) → `unsafe { guest_mem::read_opt(ptr) }`.
- Ganti `core::ptr::write_bytes(ptr, 0, size_of::<T>())` → `unsafe { guest_mem::zero_opt(ptr) }`.
- Ganti `core::slice::from_raw_parts(_mut)` untuk `u8` → `unsafe { guest_mem::guest_bytes(_mut)(ptr, len) }`.
- Ganti `core::ptr::copy_nonoverlapping` ke/dari buffer guest → `unsafe { guest_mem::copy_to_guest(...) }` / `copy_from_guest(...)`.
- Jaga setiap blok `unsafe` tetap memiliki `// SAFETY:` spesifik, tidak ada `#[allow]`, dan `ntdll/mod.rs` tetap `<= 1.000` baris.

- [ ] **Step 3: Verifikasi GREEN (metrik penurunan + Clippy + test `linux-host` & `executable-runner`)**

Run: `for f in crates/linux-host/src/win32/msvcrt/{ucrt_sdk_ext,ucrt_ext_io,convert_locale,ucrt_startup_math,ucrt_sdk_scanf}.rs crates/linux-host/src/win32/ntdll/{mod,process_info}.rs crates/linux-host/src/win32/ntoskrnl/{wdm_core,wdm_ps_mm}.rs; do printf "%4d %s\n" "$(rg -c 'read_unaligned|write_unaligned|copy_nonoverlapping|from_raw_parts|\.read\(\)|\.write\(' "$f" || echo 0)" "$f"; done | awk '{s+=$1; print} END {printf "%4d TOTAL\n", s}' && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -p executable-runner`
Expected: Total raw op Batch 1 `<= 52` (>=85% turun), 0 warning Clippy, seluruh test PASS.

- [ ] **Step 4: Commit**

```bash
git add crates/linux-host/src/win32/msvcrt/ crates/linux-host/src/win32/ntdll/ crates/linux-host/src/win32/ntoskrnl/
git commit -m "refactor(guest-mem): migrate msvcrt, ntdll, and ntoskrnl raw pointer ops to typed guest_mem"
```

---

### Task 5: Pilar 3c — Migrasi `guest_mem` Batch 2 (7 File: `advapi32`, `shell`, `ws2_32`, `dwrite`, `oleaut32`, `dinput8`, `hid`)

**Files:**
- Modify: `crates/linux-host/src/win32/advapi32/registry_api.rs`
- Modify: `crates/linux-host/src/win32/shell/shlwapi_path_reg.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/socket.rs`
- Modify: `crates/linux-host/src/win32/dwrite/font_face.rs`
- Modify: `crates/wayland-runner/src/win32/ole/oleaut32.rs`
- Modify: `crates/wayland-runner/src/win32/input_api/dinput8/device.rs`
- Modify: `crates/wayland-runner/src/win32/input_api/hid/mod.rs`

**Interfaces:**
- Consumes: `linux_host::win32::guest_mem::{guest_bytes, guest_bytes_mut, read_opt, write_opt, zero_opt, copy_to_guest, copy_from_guest, write_out_u32, write_out_u64}` (Task 3)
- Produces: >= 85% eliminasi total operasi raw pointer langsung pada seluruh 16 file prioritas (dari baseline 574 op → <= 86 op).

- [ ] **Step 1: Migrasikan 7 file Batch 2 ke primitive `guest_mem`**

- Migrasikan `advapi32/registry_api.rs` (40 op), `shell/shlwapi_path_reg.rs` (39 op), `ws2_32/socket.rs` (27 op), `dwrite/font_face.rs` (26 op), `ole/oleaut32.rs` (44 op), `dinput8/device.rs` (13 op), dan `hid/mod.rs` (36 op) dengan aturan soundness yang sama seperti Task 4.
- Pastikan `ws2_32/socket.rs` (`926` baris) dan `oleaut32.rs` (`933` baris) tetap `<= 1.000` baris produksi.

- [ ] **Step 2: Verifikasi GREEN (metrik gabungan 16 file + Clippy + full test `linux-host`, `executable-runner`, `wayland-runner`)**

Run:
```bash
for f in \
  crates/linux-host/src/win32/msvcrt/{ucrt_sdk_ext,ucrt_ext_io,convert_locale,ucrt_startup_math,ucrt_sdk_scanf}.rs \
  crates/linux-host/src/win32/ntdll/{mod,process_info}.rs \
  crates/linux-host/src/win32/ntoskrnl/{wdm_core,wdm_ps_mm}.rs \
  crates/linux-host/src/win32/advapi32/registry_api.rs \
  crates/linux-host/src/win32/shell/shlwapi_path_reg.rs \
  crates/linux-host/src/win32/ws2_32/socket.rs \
  crates/linux-host/src/win32/dwrite/font_face.rs \
  crates/wayland-runner/src/win32/ole/oleaut32.rs \
  crates/wayland-runner/src/win32/input_api/dinput8/device.rs \
  crates/wayland-runner/src/win32/input_api/hid/mod.rs; do
  printf "%4d %s\n" "$(rg -c 'read_unaligned|write_unaligned|copy_nonoverlapping|from_raw_parts|\.read\(\)|\.write\(' "$f" || echo 0)" "$f"
done | awk '{s+=$1; print} END {printf "%4d / 574 REMAINING (%.1f%% migrated)\n", s, (574.0-s)*100.0/574.0}' && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p linux-host -p executable-runner && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: Migrasi `>= 85.0%` (`<= 86` op tersisa), 0 warning Clippy, seluruh test PASS.

- [ ] **Step 3: Commit**

```bash
git add crates/linux-host/src/win32/{advapi32/registry_api.rs,shell/shlwapi_path_reg.rs,ws2_32/socket.rs,dwrite/font_face.rs} crates/wayland-runner/src/win32/{ole/oleaut32.rs,input_api/dinput8/device.rs,input_api/hid/mod.rs}
git commit -m "refactor(guest-mem): migrate advapi32, shell, ws2_32, dwrite, oleaut32, dinput8, and hid to typed guest_mem"
```

---

### Task 6: Pilar 3d — `DynamicLibrary::symbol_as<F: Copy>` (9 File) & Eliminasi `transmute` Non-Fn-Pointer (`overlay_ipc/mod.rs`)

**Files:**
- Modify: `crates/wayland-runner/src/backend/process/ffi.rs`
- Modify: `crates/wayland-runner/src/backend/audio/fallback.rs`
- Modify: `crates/wayland-runner/src/backend/audio/pipewire.rs`
- Modify: `crates/wayland-runner/src/backend/input/xkb.rs`
- Modify: `crates/wayland-runner/src/backend/net_crypto/authenticode.rs`
- Modify: `crates/wayland-runner/src/backend/net_crypto/hooks.rs`
- Modify: `crates/wayland-runner/src/backend/vulkan/bridge.rs`
- Modify: `crates/wayland-runner/src/backend/wayland/scale.rs`
- Modify: `crates/wayland-runner/src/win32/gdi32/canvas_font.rs`
- Modify: `crates/wayland-runner/src/win32/winhttp/transport.rs`
- Modify: `crates/wayland-runner/src/win32/user32/overlay_ipc/mod.rs`

**Interfaces:**
- Consumes: `windows_runtime::core::bytes::{read_u32_le, read_u64_le, read_u16_le, write_u32_le, write_u64_le, write_u16_le}` (Wave 2)
- Produces:
  - `DynamicLibrary::symbol_as<F: Copy>(&self, name: &str) -> Result<F, String>` (`pub unsafe fn`) di `crates/wayland-runner/src/backend/process/ffi.rs`
  - `OverlayInputEvent::{to_bytes, from_bytes}` bebas `unsafe` & bebas `transmute` di `crates/wayland-runner/src/win32/user32/overlay_ipc/mod.rs`

- [ ] **Step 1: Tulis unit test gagal (RED) untuk `DynamicLibrary::symbol_as` dan `OverlayInputEvent` LE round-trip (Review Focus #4)**

```rust
// crates/wayland-runner/src/backend/process/ffi.rs (#[cfg(test)])
#[test]
fn dynamic_library_symbol_as_loads_fn_ptr_and_rejects_missing_or_nul_name() {
    let Ok(lib) = DynamicLibrary::open("libc.so.6") else {
        panic!("expected libc.so.6 to open");
    };
    // SAFETY: `getpid` adalah simbol C standar ber-ABI `extern "C" fn() -> i32`.
    let getpid_fn: Result<unsafe extern "C" fn() -> i32, String> = unsafe { lib.symbol_as("getpid") };
    let Ok(f) = getpid_fn else {
        panic!("expected getpid symbol");
    };
    // SAFETY: `getpid` tidak mengambil argumen dan selalu aman dipanggil.
    let pid = unsafe { f() };
    assert!(pid > 0);
    // SAFETY: Nama invalid/hilang harus mengembalikan Err tanpa UB.
    assert!(unsafe { lib.symbol_as::<unsafe extern "C" fn()>("__no_such_sym_xyz") }.is_err());
    assert!(unsafe { lib.symbol_as::<unsafe extern "C" fn()>("bad\0name") }.is_err());
}

// crates/wayland-runner/src/win32/user32/overlay_ipc/mod.rs (#[cfg(test)])
#[test]
fn overlay_input_event_le_serialization_roundtrips_negative_coords_and_rejects_bad_len() {
    let ev = OverlayInputEvent {
        kind: OVL_EVT_WHEEL,
        pressed: 1,
        mods: MOD_SHIFT | MOD_CTRL,
        text_len: 3,
        key_or_btn: 0x1234_5678,
        x: -320,
        y: -180,
        v_delta_120: -120,
        h_delta_120: 240,
        time_ms: 0xDEAD_BEEF,
        owner_hwnd: 0x0010_0001_0002_0003,
        child_hwnd: 0x0020_0004_0005_0006,
        text: *b"abc\0\0\0\0\0",
    };
    let bytes = ev.to_bytes();
    assert_eq!(bytes.len(), 48);
    assert_eq!(&bytes[8..12], &(-320i32).to_le_bytes());
    assert_eq!(&bytes[12..16], &(-180i32).to_le_bytes());
    assert_eq!(&bytes[16..18], &(-120i16).to_le_bytes());
    assert_eq!(OverlayInputEvent::from_bytes(&bytes), Some(ev));
    assert_eq!(OverlayInputEvent::from_bytes(&bytes[..47]), None);
    assert_eq!(OverlayInputEvent::from_bytes(&[0u8; 49]), None);
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner -- dynamic_library_symbol_as overlay_input_event_le_serialization --test-threads=1`
Expected: FAIL compile (`no method named symbol_as`).

- [ ] **Step 3: Implementasikan `DynamicLibrary::symbol_as`, migrasikan 9 file `dlsym`, dan ganti `transmute` di `overlay_ipc/mod.rs`**

1. Di `crates/wayland-runner/src/backend/process/ffi.rs`:
   - Tambah:
     ```rust
     pub unsafe fn symbol_as<F: Copy>(&self, name: &str) -> Result<F, String> {
         const { assert!(core::mem::size_of::<F>() == core::mem::size_of::<*mut c_void>()); }
         let ptr = self.symbol(name)?.as_ptr();
         // SAFETY: Pemanggil menjamin ABI simbol `name` cocok dengan tipe fungsi `F`, dan
         // `const` assert di atas menjamin `size_of::<F>() == size_of::<*mut c_void>()`.
         Ok(unsafe { core::mem::transmute_copy(&ptr) })
     }
     ```
2. Migrasikan seluruh 9 file pemanggil `DynamicLibrary::symbol` di `crates/wayland-runner/src/` (`audio/{fallback,pipewire}.rs`, `input/xkb.rs`, `net_crypto/{authenticode,hooks}.rs`, `vulkan/bridge.rs`, `wayland/scale.rs`, `gdi32/canvas_font.rs`, `winhttp/transport.rs`): ganti semua `core::mem::transmute(lib.symbol("...")?.as_ptr())` (termasuk 15 simbol `libssl.so.3` di `winhttp/transport.rs:117-150`) menjadi `lib.symbol_as("...")?`. *(Catatan: simbol data non-fungsi seperti `wl_registry_interface` tetap memakai `lib.symbol("...")?.as_ptr().cast()` tanpa `transmute`.)*
3. Di `crates/wayland-runner/src/win32/user32/overlay_ipc/mod.rs:101-115`:
   - Implementasikan `OverlayInputEvent::to_bytes` (0 `unsafe`) menulis 13 field little-endian ke `[u8; 48]` via `write_u32_le`/`write_u16_le`/`write_u64_le` (`windows_runtime::core::bytes`) dan `from_bytes` (0 `unsafe`) membaca via `read_u32_le`/`read_u16_le`/`read_u64_le`.

- [ ] **Step 4: Verifikasi GREEN (0 raw `dlsym` `transmute` di 9 file + 0 non-fn `transmute` + Clippy + test `wayland-runner`)**

Run:
```bash
echo "=== DLSYM TRANSMUTES IN 9 FILES ===" && \
(rg -n 'transmute' crates/wayland-runner/src/backend/{audio/{fallback,pipewire},input/xkb,net_crypto/{authenticode,hooks},vulkan/bridge,wayland/scale}.rs crates/wayland-runner/src/win32/{gdi32/canvas_font,winhttp/transport}.rs || echo "CLEAN: 0 dlsym transmutes") && \
echo "=== OVERLAY_IPC TRANSMUTES ===" && \
(rg -n 'transmute' crates/wayland-runner/src/win32/user32/overlay_ipc/ || echo "CLEAN: 0 overlay_ipc transmutes") && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: Kedua grep mencetak `CLEAN` (seluruh 124 `dlsym` transmute terpusat di `DynamicLibrary::symbol_as` dan 0 non-fn `transmute`), 0 warning Clippy, seluruh test `wayland-runner` PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/backend/ crates/wayland-runner/src/win32/{gdi32/canvas_font.rs,winhttp/transport.rs,user32/overlay_ipc/mod.rs}
git commit -m "refactor(ffi): centralize dlsym casts in DynamicLibrary::symbol_as and remove OverlayInputEvent transmutes"
```

---

### Task 7: Pilar 4a — Tutup 3 Leak Tabel GDI/User32 + Audit `region_table`/`ssa_table` + Batasi `PREMUL_SCRATCH`

**Files:**
- Modify: `crates/wayland-runner/src/win32/gdi32/stubs.rs`
- Modify: `crates/wayland-runner/src/win32/gdi32/mod.rs`
- Modify: `crates/wayland-runner/src/win32/gdi32/canvas_ops.rs`
- Modify: `crates/wayland-runner/src/win32/gdi32/tests.rs`
- Modify: `crates/wayland-runner/src/win32/user32/stubs.rs`
- Modify: `crates/wayland-runner/src/win32/user32/message_pump.rs`
- Modify: `crates/wayland-runner/src/win32/user32/window.rs`
- Modify: `crates/wayland-runner/src/win32/user32/tests/window_msg.rs`

**Interfaces:**
- Consumes: `gdi32/stubs.rs` (`font_table`, `dc_clip_table`, `delete_dc_clip`), `user32/stubs.rs` (`prop_store`)
- Produces:
  - `gdi32::stubs::delete_font_handle(obj: u64) -> bool` (dipanggil dari `gdi32_delete_object`)
  - `pub(crate) fn gdi32::delete_dc_clip(hdc: u64)` (dipanggil dari 3 jalur di `user32`: `user32_release_dc`, eviksi `MAX_TRACKED_DCS`, dan `DestroyWindow` — selalu SETELAH melepas `state_lock()`)
  - `user32::stubs::cleanup_window_props(hwnd: u64)` (dipanggil dari `DestroyWindow` setelah melepas `state_lock()`)
  - `gdi32::canvas_ops::shrink_scratch_if_oversized(buf: &mut Vec<u8>)` (cap `4 MiB` → susut ke `1 MiB` saat `len < 1 MiB`)

- [ ] **Step 1: Tulis 4 unit test gagal (RED) untuk 3 leak tabel, Review Focus #5, dan `PREMUL_SCRATCH`**

```rust
// crates/wayland-runner/src/win32/gdi32/tests.rs
#[test]
fn gdi32_delete_object_removes_font_table_entry() {
    let mut lf = [0u8; 92];
    lf[0..4].copy_from_slice(&(-16i32).to_le_bytes());
    let hfont = stubs::gdi_create_font_indirect_w(lf.as_ptr());
    assert_ne!(hfont, 0);
    assert!(stubs::font_table_contains_for_test(hfont));
    assert_eq!(gdi32_delete_object(hfont), 1);
    assert!(!stubs::font_table_contains_for_test(hfont), "DeleteObject must remove font_table entry");
}

#[test]
fn gdi32_premul_scratch_shrinks_after_oversized_blit() {
    let mut buf = Vec::with_capacity(8 * 1024 * 1024);
    buf.resize(512 * 1024, 0u8);
    canvas_ops::shrink_scratch_if_oversized(&mut buf);
    assert!(buf.capacity() <= 1024 * 1024 + 4096, "oversized scratch must shrink toward 1 MiB");
    // Saat frame aktif masih besar (>= 1 MiB), kapasitas tidak disusutkan secara prematur.
    let mut big = Vec::with_capacity(6 * 1024 * 1024);
    big.resize(2 * 1024 * 1024, 0u8);
    let cap_before = big.capacity();
    canvas_ops::shrink_scratch_if_oversized(&mut big);
    assert_eq!(big.capacity(), cap_before);
}

// crates/wayland-runner/src/win32/user32/tests/window_msg.rs
#[test]
fn user32_destroy_window_cleans_up_prop_store_and_dc_clip_entries() {
    let make_win = |cls: &str| -> u64 {
        let cls_w: Vec<u16> = cls.encode_utf16().chain(core::iter::once(0)).collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: 0x1000,
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x2000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_w.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);
        let hwnd = user32_create_window_ex_w(
            0, cls_w.as_ptr(), core::ptr::null(), 0, 0, 0, 120, 80, 0, 0, 0x2000, core::ptr::null_mut(),
        );
        assert_ne!(hwnd, 0);
        hwnd
    };
    let hwnd_a = make_win("PropClipWinA");
    let hwnd_b = make_win("PropClipWinB");
    let key: Vec<u16> = "TestPropKey\0".encode_utf16().collect();
    assert_eq!(stubs::u32_set_prop_w(hwnd_a, key.as_ptr(), 0x1111), 1);
    assert_eq!(stubs::u32_set_prop_w(hwnd_b, key.as_ptr(), 0x2222), 1);

    let hdc_a = message_pump::user32_get_dc(hwnd_a);
    let hdc_b = message_pump::user32_get_dc(hwnd_b);
    crate::win32::gdi32::insert_dc_clip_for_test(hdc_a);
    crate::win32::gdi32::insert_dc_clip_for_test(hdc_b);

    // 1. ReleaseDC membersihkan dc_clip_table untuk hdc_b saja.
    assert_eq!(message_pump::user32_release_dc(hwnd_b, hdc_b), 1);
    assert!(!crate::win32::gdi32::dc_clip_contains_for_test(hdc_b));
    assert!(crate::win32::gdi32::dc_clip_contains_for_test(hdc_a));

    // 2. DestroyWindow(hwnd_a) membersihkan prop_store & dc_clip_table milik hwnd_a tanpa mengganggu hwnd_b.
    assert_eq!(window::user32_destroy_window(hwnd_a), 1);
    assert_eq!(stubs::u32_get_prop_w(hwnd_a, key.as_ptr()), 0);
    assert_eq!(stubs::u32_get_prop_w(hwnd_b, key.as_ptr()), 0x2222);
    assert!(!crate::win32::gdi32::dc_clip_contains_for_test(hdc_a));

    // 3. Eviksi MAX_TRACKED_DCS pada user32_get_dc membersihkan dc_clip_table milik DC tertua.
    let hdc_oldest = message_pump::user32_get_dc(hwnd_b);
    crate::win32::gdi32::insert_dc_clip_for_test(hdc_oldest);
    for _ in 0..MAX_TRACKED_DCS {
        let _ = message_pump::user32_get_dc(hwnd_b);
    }
    assert!(!crate::win32::gdi32::dc_clip_contains_for_test(hdc_oldest));
    assert_eq!(window::user32_destroy_window(hwnd_b), 1);
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p wayland-runner -- gdi32_delete_object_removes_font_table gdi32_premul_scratch_shrinks user32_destroy_window_cleans_up_prop_store --test-threads=1`
Expected: FAIL compile / FAIL assertion (entry `font_table`, `dc_clip_table`, dan `prop_store` bocor sebelum fix).

- [ ] **Step 3: Implementasikan 3 cleanup tabel, audit `region_table`/`ssa_table`, dan cap `PREMUL_SCRATCH`**

1. `crates/wayland-runner/src/win32/gdi32/stubs.rs` & `gdi32/mod.rs`:
   - Ubah visibilitas `gdi_create_font_indirect_w` ke `pub(super)` agar dapat dipanggil langsung oleh unit test `gdi32/tests.rs` tanpa `transmute`.
   - Tambah `pub(super) fn delete_font_handle(obj: u64) -> bool { font_table().lock().unwrap_or_else(|e| e.into_inner()).remove(&obj).is_some() }` (dan `#[cfg(test)] pub(super) fn font_table_contains_for_test(obj: u64) -> bool`).
   - Panggil `let _ = stubs::delete_font_handle(obj);` di `gdi32_delete_object` (`gdi32/mod.rs:186`).
   - Ekspor `pub(crate) fn delete_dc_clip(hdc: u64) { stubs::delete_dc_clip(hdc); }` (plus helper `#[cfg(test)]` `insert_dc_clip_for_test` / `dc_clip_contains_for_test`) di `gdi32/mod.rs`.
2. `crates/wayland-runner/src/win32/user32/{stubs.rs, message_pump.rs, window.rs}`:
   - Tambah `pub(super) fn cleanup_window_props(hwnd: u64)` di `user32/stubs.rs` (`prop_store().lock()...retain(|(h, _), _| *h != hwnd)`).
   - Di `user32_get_dc` (`message_pump.rs:764`): tangkap `let evicted_hdc = if g.dc_windows.len() >= MAX_TRACKED_DCS { Some(g.dc_windows.remove(0).0) } else { None };`, lepas `g` (`drop(g);`), lalu `if let Some(old_hdc) = evicted_hdc { crate::win32::gdi32::delete_dc_clip(old_hdc); }`.
   - Di `user32_release_dc` (`message_pump.rs:770`): setelah lepas `g` (`drop(g);`), panggil `crate::win32::gdi32::delete_dc_clip(hdc);`.
   - Di `DestroyWindow` (`window.rs:641`): kumpulkan `removed_dcs: smallvec::SmallVec<[u64; 8]>` dari `guard.dc_windows` yang ber-`h == hwnd`, panggil `guard.dc_windows.retain(|&(_, h)| h != hwnd);`, lalu SETELAH `drop(guard)` (untuk mencegah lock-ordering deadlock dengan `state_lock`), panggil `stubs::cleanup_window_props(hwnd);` dan untuk setiap `hdc` di `removed_dcs` panggil `crate::win32::gdi32::delete_dc_clip(hdc);`.
3. Audit `region_table` (`gdi32/stubs.rs`) dan `ssa_table` (`gdi32/compat_ext.rs`): verifikasi keduanya sudah memiliki pelepasan deterministik (`delete_region_handle` dan `ScriptStringFree`) tanpa entri yatim.
4. Di `crates/wayland-runner/src/win32/gdi32/canvas_ops.rs:191`:
   - Tambah `pub(super) fn shrink_scratch_if_oversized(buf: &mut Vec<u8>)`: jika `buf.capacity() > 4 * 1024 * 1024 && buf.len() < 1024 * 1024`, panggil `buf.shrink_to(1024 * 1024)`.
   - Panggil `shrink_scratch_if_oversized(&mut scratch)` di akhir `with_window_surface_premul` setelah `f(w, h, &scratch)` selesai.

- [ ] **Step 4: Verifikasi GREEN**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test -p wayland-runner -- --test-threads=1 && wc -l crates/wayland-runner/src/win32/gdi32/{mod,stubs,canvas_ops}.rs crates/wayland-runner/src/win32/user32/{window,message_pump,stubs}.rs`
Expected: 0 warning Clippy, seluruh test `wayland-runner` PASS, seluruh file `<= 1.000` baris produksi.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/win32/gdi32/ crates/wayland-runner/src/win32/user32/
git commit -m "fix(memory): close GDI font/clip and User32 prop_store leaks and cap PREMUL_SCRATCH"
```

---

### Task 8: Pilar 4b — `SmallVec` Inline-First di `dwrite/truetype/{cff,glyf}.rs` & Checked Pixel Indexing di `overlay_ipc/consumer.rs`

**Files:**
- Modify: `crates/linux-host/src/win32/dwrite/truetype/mod.rs`
- Modify: `crates/linux-host/src/win32/dwrite/truetype/cff.rs`
- Modify: `crates/linux-host/src/win32/dwrite/truetype/glyf.rs`
- Modify: `crates/linux-host/src/win32/dwrite/truetype/rasterizer.rs`
- Modify: `crates/linux-host/src/win32/dwrite/truetype/tests.rs`
- Modify: `crates/linux-host/src/win32/dwrite/font_face.rs`
- Modify: `crates/wayland-runner/src/win32/user32/overlay_ipc/consumer.rs`

**Interfaces:**
- Consumes: `smallvec::SmallVec` (panjang array standar `16`/`32`/`64`), `OVERLAY_HEADER_SIZE`
- Produces:
  - `pub type ContourSegments = smallvec::SmallVec<[OutlineSegment; 32]>;` di `crates/linux-host/src/win32/dwrite/truetype/mod.rs`
  - `SfntFont::glyph_contours(&self, glyph_id: u16) -> Vec<ContourSegments>` & `cff::decode_cff_glyph_contours(cff: &[u8], glyph_id: u16) -> Vec<ContourSegments>`
  - `pub(super) fn checked_overlay_alpha_offset(width: u32, height: u32, x: i32, y: i32, client_x: i32, client_y: i32, mapped_len: usize) -> Option<usize>` di `crates/wayland-runner/src/win32/user32/overlay_ipc/consumer.rs`

- [ ] **Step 1: Tulis 2 unit test gagal (RED) untuk `dwrite` `SmallVec` spill & `overlay_ipc/consumer.rs` checked indexing (Review Focus #5)**

```rust
// crates/linux-host/src/win32/dwrite/truetype/tests.rs
#[test]
fn dwrite_cff_and_glyf_smallvec_paths_match_exact_raster_output() {
    // 1. Happy path inline: glyph sederhana <= 32 segmen tidak spill ke heap.
    let mut pts_small = smallvec::SmallVec::<[(f32, f32, bool); 64]>::new();
    for i in 0..8u16 {
        pts_small.push((f32::from(i * 10), f32::from((i % 2) * 10), true));
    }
    let segs_small = super::glyf::build_contour_segments_for_test(&pts_small);
    assert_eq!(segs_small.len(), 8);
    assert!(!segs_small.spilled());

    // 2. Boundary spill ke heap: glyph kompleks 80 titik (> 32 segmen & > 64 titik).
    let mut pts_large = smallvec::SmallVec::<[(f32, f32, bool); 64]>::new();
    for i in 0..80u16 {
        pts_large.push((f32::from(i * 4), f32::from((i % 3) * 4), true));
    }
    assert!(pts_large.spilled());
    let segs_large = super::glyf::build_contour_segments_for_test(&pts_large);
    assert_eq!(segs_large.len(), 80);
    assert!(segs_large.spilled());
}

// crates/wayland-runner/src/win32/user32/overlay_ipc/consumer.rs (#[cfg(test)])
#[test]
fn overlay_consumer_checked_pixel_indexing_handles_truncated_buffer() {
    let mapped_len = OVERLAY_HEADER_SIZE + 10 * 10 * 4;
    // Happy path: (2, 3) pada overlay 10x10 di origin (100, 50).
    assert_eq!(
        checked_overlay_alpha_offset(10, 10, 100, 50, 102, 53, mapped_len),
        Some(OVERLAY_HEADER_SIZE + (3 * 10 + 2) * 4 + 3)
    );
    // Out-of-rect / ukuran nol.
    assert_eq!(checked_overlay_alpha_offset(0, 10, 0, 0, 0, 0, mapped_len), None);
    assert_eq!(checked_overlay_alpha_offset(10, 10, 100, 50, 99, 50, mapped_len), None);
    assert_eq!(checked_overlay_alpha_offset(10, 10, 100, 50, 110, 50, mapped_len), None);
    // Buffer SHM terpotong (koordinat (9, 9) di dalam rect 10x10 pada origin (100, 50), tapi melewati `mapped_len`).
    assert_eq!(
        checked_overlay_alpha_offset(10, 10, 100, 50, 109, 59, OVERLAY_HEADER_SIZE + 16),
        None
    );
    // Koordinat ekstrem / overflow perkalian width * height tidak panic dan mengembalikan None.
    assert_eq!(
        checked_overlay_alpha_offset(u32::MAX, u32::MAX, i32::MIN, i32::MIN, i32::MAX, i32::MAX, usize::MAX),
        None
    );
}
```

- [ ] **Step 2: Jalankan test untuk memverifikasi RED**

Run: `cargo test -p linux-host -- dwrite_cff_and_glyf_smallvec_paths && cargo test -p wayland-runner -- overlay_consumer_checked_pixel_indexing --test-threads=1`
Expected: FAIL compile (`build_contour_segments_for_test` dan `checked_overlay_alpha_offset` belum ada).

- [ ] **Step 3: Implementasikan `SmallVec` di `dwrite/truetype/{cff,glyf}.rs` dan checked pixel indexing di `overlay_ipc/consumer.rs`**

1. Di `crates/linux-host/src/win32/dwrite/truetype/mod.rs`:
   - Tambah `pub type ContourSegments = smallvec::SmallVec<[OutlineSegment; 32]>;` (ukuran ~912 byte — stack frame fungsi tetap `< 4 KiB`).
2. Di `crates/linux-host/src/win32/dwrite/truetype/cff.rs`:
   - Ganti `stack: Vec<i32>` di parser DICT menjadi `SmallVec<[i32; 64]>`.
   - Ganti `stack: Vec<f32>` di `CffInterpreter` menjadi `SmallVec<[f32; 64]>`, `current_contour: ContourSegments`, dan `contours: Vec<ContourSegments>`.
3. Di `crates/linux-host/src/win32/dwrite/truetype/glyf.rs`:
   - Ubah `end_pts: SmallVec<[u16; 16]>`, `flags: SmallVec<[u8; 64]>`, `xs: SmallVec<[i32; 64]>`, `ys: SmallVec<[i32; 64]>`, `pts: SmallVec<[(f32, f32, bool); 64]>`, `build_contour_segments(...) -> ContourSegments`, dan `glyph_contours(...) -> Vec<ContourSegments>`.
   - Ekspor `#[cfg(test)] pub(super) fn build_contour_segments_for_test(pts: &[(f32, f32, bool)]) -> ContourSegments`.
   - Sesuaikan tipe pemanggil di `rasterizer.rs` / `font_face.rs` bila perlu (iterasi `&contour` tetap cocok otomatis).
4. Di `crates/wayland-runner/src/win32/user32/overlay_ipc/consumer.rs`:
   - Implementasikan `pub(super) fn checked_overlay_alpha_offset(width: u32, height: u32, x: i32, y: i32, client_x: i32, client_y: i32, mapped_len: usize) -> Option<usize>`:
     - Validasi `width > 0 && height > 0`.
     - Hitung `dx = client_x.checked_sub(x)?; dy = client_y.checked_sub(y)?;`; konversi `lx = u32::try_from(dx).ok()?; ly = u32::try_from(dy).ok()?;`; cek `lx < width && ly < height`.
     - Hitung `row = usize::try_from(ly).ok()?.checked_mul(usize::try_from(width).ok()?)?;`
     - `pixel = row.checked_add(usize::try_from(lx).ok()?)?;`
     - `off = OVERLAY_HEADER_SIZE.checked_add(pixel.checked_mul(4)?)?.checked_add(3)?;`
     - `(off < mapped_len).then_some(off)`.
   - Gunakan `checked_overlay_alpha_offset` di `hit_test_consumed_overlay` sambil **mempertahankan** `unsafe { c.mapping.as_ptr().add(off).read_volatile() }`.

- [ ] **Step 4: Verifikasi GREEN**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo test -p linux-host -- win32::dwrite && cargo test -p wayland-runner -- win32::user32::overlay_ipc --test-threads=1`
Expected: 0 warning Clippy, seluruh test `dwrite` & `overlay_ipc` PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/linux-host/src/win32/dwrite/ crates/wayland-runner/src/win32/user32/overlay_ipc/consumer.rs
git commit -m "perf(memory): use SmallVec in TrueType/CFF glyph decoder and checked pixel indexing in overlay consumer"
```

---

### Task 9: Gerbang Verifikasi Penuh Workspace, Audit Metrik Wave 3, & Live Smoke Check

**Files:**
- Verify only (perbaiki bila ada regresi/pelanggaran batas ukuran atau lint).

**Interfaces:**
- Consumes: Semua commit Task 1–8 di `.worktrees/wave-3`.
- Produces: Bukti segar Clippy, Miri, Full Workspace Tests, Audit Metrik 4 Pilar, Audit Ukuran File, dan Live Smoke Check.

- [ ] **Step 1: Jalankan audit statis wajib 4 Pilar & batas ukuran file**

Run:
```bash
echo "=== 1. STATIC MUT (MUST BE 0) ===" && \
(rg -n 'static mut' crates/ || echo "CLEAN: 0 static mut") && \
echo "=== 2. BOX RAW IN 7 WORKER FILES (MUST BE 0) ===" && \
(rg -n 'Box::(into_raw|from_raw)' crates/linux-host/src/win32/kernel32/{threadpool,timer_wait}.rs crates/linux-host/src/win32/ws2_32/reactor.rs crates/linux-host/src/ipc/named_pipe/{reactor,io,mod}.rs crates/linux-host/src/win32/misc/winmm.rs || echo "CLEAN: 0 Box raw") && \
echo "=== 3. DLSYM TRANSMUTE IN 9 FILES (MUST BE 0) ===" && \
(rg -n 'transmute' crates/wayland-runner/src/backend/{audio/{fallback,pipewire},input/xkb,net_crypto/{authenticode,hooks},vulkan/bridge,wayland/scale}.rs crates/wayland-runner/src/win32/{gdi32/canvas_font,winhttp/transport}.rs crates/wayland-runner/src/win32/user32/overlay_ipc/ || echo "CLEAN: 0 dlsym/overlay transmutes") && \
echo "=== 4. NO ALLOW / UNWRAP / EXPECT IN DIFF ===" && \
(git diff 87978e5..HEAD -- 'crates/**/*.rs' | rg '^\+.*(#!?\[allow\(|\.unwrap\(|\.expect\()' || echo "CLEAN: no allow/unwrap/expect") && \
echo "=== 5. TOUCHED FILE LINE COUNTS (TOP 25) ===" && \
git diff --name-only --diff-filter=AM 87978e5..HEAD -- 'crates/**/*.rs' | xargs -r wc -l | sort -n | tail -n 25
```
Expected: Semua audit mencetak `CLEAN`, dan seluruh file produksi yang disentuh `<= 1.000` baris (`<= 1.200` total).

- [ ] **Step 2: Jalankan gerbang penuh Clippy, Miri, dan seluruh test workspace**

Run:
```bash
cargo clippy --workspace --all-targets -- -D warnings && \
cargo +nightly miri test -p portable-executable -p windows-runtime && \
cargo test --workspace --exclude wayland-runner && \
cargo test -p wayland-runner -- --test-threads=1
```
Expected: 0 warning Clippy, Miri 100% PASS (0 UB, 0 leak), dan seluruh unit + E2E test workspace PASS.

- [ ] **Step 3: Build binary rilis & jalankan live smoke check (`dx12_smoke.exe`, ZZZ, HSR, WuWa DX11/DX12)**

1. `cargo build --release -p wayland-runner && git status -s` (pastikan `git status -s` kosong).
2. Jalankan `dx12_smoke.exe` dengan prefix sementara `/tmp/wave3_dx12` (`WAYLAND_DISPLAY=wayland-1 XDG_RUNTIME_DIR=/run/user/1000 DISPLAY=:0 < /dev/null`):
   - Quiet: `RC=0`, `stderr` 0 byte, `PASS: dx12-smoke-present`.
   - `DEBUG_INFO=1`: log diagnostik DXVK/VKD3D normal.
3. Jalankan smoke singkat ZZZ DX11 (`DXVK_HUD=fps,memory,compiler`), HSR DX11 (`DXVK_HUD=fps,memory,compiler`), serta WuWa DX11 (`DXVK_HUD=fps,memory,compiler`) & WuWa DX12 memakai prefix sementara `/tmp/wave3_*` tanpa menyentuh `/home/budicuy/.local/share/dolphin-shadow/prefixes/wuwa` atau shader cache GPU; verifikasi 0 crash, 0 trap, dan 0 proses orphan (`dolphin-shadow`/`exe`) setelah cleanup `/tmp/wave3_*`.
