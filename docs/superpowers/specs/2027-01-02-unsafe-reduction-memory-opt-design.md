# Desain Wave 3: Reduksi `unsafe` & Optimasi Memori

- **Tanggal:** 2027-01-02
- **Status:** Approved (disetujui user 2027-01-02 — siap masuk `/writing-plans`)
- **Lingkup Workspace:** `crates/windows-runtime`, `crates/linux-host`, `crates/wayland-runner`
- **Prasyarat Eksekusi:** **Dijalankan secara berurutan tepat SETELAH Wave 2 selesai di-merge ke `main`** (sehingga `windows_runtime::core::{bytes, fmt_buf, com_types}`, `linux_host::win32::guest_mem`, dan `wayland_runner::win32::ole::com_base` sudah tersedia); mematuhi penuh `AGENTS.md` (`#![no_std]` di 4 crate inti, zero `#[allow]`, zero `.unwrap()`/`.expect()`, header copyright resmi, batas `<= 1.000` baris produksi / `<= 1.200` total, nol label historis `wave*`/`dolphin`/`shadow` di `crates/`, lulus Miri pada `portable-executable` & `windows-runtime`).

---

## 1. Tujuan & Latar Belakang (*Intent & Why*)

Audit seluruh 382 file `.rs` menunjukkan bahwa `portable-executable` dan `windows-runtime` sudah **0 `unsafe`**, sedangkan **3.815 blok `unsafe`** terkonsentrasi di `linux-host` (2.535) dan `wayland-runner` (1.280). Dari jumlah tersebut:
- **14 `static mut`** di seluruh workspace: 13 di `crates/linux-host/src/win32/msvcrt/ucrt_startup_math.rs` (termasuk `CRT_TM_STATIC` yang berpotensi data race antar-thread saat `localtime`/`gmtime` dipanggil bersamaan) + 1 (`STANDARD_IOB`) di `crates/linux-host/src/win32/msvcrt/mod.rs:166`.
- **35+ pola `Box::into_raw`/`Box::from_raw` manual** diulang di 7 file worker thread (`kernel32/threadpool.rs`, `kernel32/timer_wait.rs`, `ws2_32/reactor.rs`, `ipc/named_pipe/reactor.rs`, `ipc/named_pipe/io.rs:44`, `ipc/named_pipe/mod.rs:329`, `misc/winmm.rs`) lengkap dengan rollback `unsafe { drop(Box::from_raw(...)) }` rawan lupa/double-free saat spawn gagal.
- **~2.269 blok (~60% seluruh `unsafe`)** adalah operasi baca/tulis/salin pointer mentah Win64 berulang (`read_unaligned`/`write_unaligned` 1.548, deref field 384, `copy_nonoverlapping` 226, `from_raw_parts` 111) yang berserakan di file logika bisnis Win32.
- **73+ `core::mem::transmute`** tersebar di seluruh FFI `dlsym` dan pemanggilan fungsi guest tanpa satu pintu verifikasi terpusat.

Di sisi memori, audit menemukan kebocoran tabel jangka panjang dan alokasi heap hot-path yang tidak perlu:
1. `gdi32_delete_object` (`gdi32/mod.rs:186`) tidak menghapus entri `font_table` (`gdi32/stubs.rs:72`).
2. `ReleaseDC` (`user32/`) tidak membersihkan `dc_clip_table` (`gdi32/stubs.rs:151`) saat DC dilepas.
3. `DestroyWindow` (`user32/window.rs:555-646`) tidak membersihkan `prop_store` (`user32/stubs.rs:47`) milik `hwnd` yang dihancurkan.
4. `PREMUL_SCRATCH` (`gdi32/canvas_ops.rs:191`) menahan kapasitas buffer penuh per-thread tanpa pernah menyusut.
5. Rasterizer font TrueType/CFF (`dwrite/truetype/{cff,glyf}.rs`) memakai `Vec` heap pada setiap glyph alih-alih `SmallVec` inline-first.
6. Aritmetika indeks piksel di `overlay_ipc/consumer.rs:95` masih memakai perkalian/penjumlahan unchecked (temuan review #16).

**Tujuan utama Wave 3:**
1. Menghapus **100% `static mut`** (14 → **0** di seluruh workspace) dan memperbaiki potensi data race `localtime`/`gmtime`.
2. Mengganti seluruh pola `Box::into_raw`/`Box::from_raw` worker thread yang berulang di 6 file dengan **1 helper aman berbasis RAII** (`spawn_typed_worker<T>`).
3. Memperluas `guest_mem` (dari Wave 2) dengan primitive typed unaligned-safe & helper `DynamicLibrary::symbol_as` sehingga operasi pointer mentah (`read_unaligned`/`write_unaligned`/`copy_nonoverlapping`/`from_raw_parts`) dan cast `dlsym` di 16 file prioritas tertinggi terpusat di permukaan sempit teraudit — tanpa fake-safe wrapper dan tanpa menggabungkan blok `unsafe` secara artifisial.
4. Menutup seluruh kebocoran memori jangka panjang yang ditemukan, mengonversi hot-path glyph ke `SmallVec`, dan menjaga latensi `ProcessHeap` tetap bebas page-fault stutter.

---

## 2. Goals, Non-Goals, & Anti-Goals

### Goals
- **0 `static mut`** di seluruh workspace (`crates/`), termasuk `STANDARD_IOB`.
- **0 `Box::from_raw` / `Box::into_raw` manual** di 7 file worker thread (`threadpool.rs`, `timer_wait.rs`, `ws2_32/reactor.rs`, `named_pipe/{reactor,io,mod}.rs`, `misc/winmm.rs`).
- **Pemusatan & pengamanan operasi pointer mentah pada 16 file prioritas + seluruh backend `DynamicLibrary`:** migrasi `read_unaligned`/`write_unaligned`/`copy_nonoverlapping`/`from_raw_parts` ke primitive `guest_mem` yang null-checked, overflow-checked, dan unaligned-safe (slice borrow khusus `u8` demi soundness Rust), serta pemusatan seluruh `dlsym` cast ke `DynamicLibrary::symbol_as` + **0 `transmute` non-fn-pointer**.
- **Tutup 3 leak tabel GDI/User32 + batasi scratch buffer + `SmallVec` di `dwrite/truetype/{cff,glyf}.rs` + aritmetika checked (dengan `read_volatile` tetap utuh) di `overlay_ipc/consumer.rs:95`.**
- **0 `unsafe`** tetap dipertahankan di `portable-executable` dan `windows-runtime` (Miri 100% PASS).

### Non-Goals
- **TIDAK** memaksakan "0 `unsafe` absolut" pada batas FFI/OS yang secara teknis mustahil di Rust (syscall Linux inline asm, inline asm SEH/TEB/context, C FFI Wayland/Vulkan/PipeWire/OpenSSL/FreeType/libpng, allocator `mmap`, dan kontrak pointer `extern "win64"`).
- **TIDAK** menambahkan `madvise(MADV_DONTNEED)` agresif pada slab `ProcessHeap` agar tidak memicu soft page-fault dan regresi stutter open-world di WuWa/HSR/ZZZ.
- **TIDAK** mengubah alamat stabil `CertContextAlloc` / `CertChainAlloc` di `crypt32/cert_store.rs` karena API Win32 CryptoAPI mengembalikan pointer struct `CERT_CONTEXT*` yang langsung di-deref oleh guest (tetap diaudit lifecycle-nya).
- **TIDAK** mengubah struktur direktori profil game atau flag target kompilasi `x86-64-v3` (lingkup Wave 4) maupun pemisahan unit test/ukuran binary (lingkup Wave 5).

### Anti-Goals
- Menurunkan performa frame-time / menaikkan stutter di WuWa DX11/DX12, HSR, atau ZZZ akibat lock contention baru atau alokasi ekstra.
- Menyembunyikan `unsafe` di balik fungsi **berlabel aman** padahal masih bergantung pada validitas pointer mentah dari guest! *(Aturan ketat Rust & `AGENTS.md`: setiap helper yang menerima raw pointer dari guest dan men-deref-nya **wajib** tetap `pub unsafe fn` dengan `# Safety` akurat — yang kita kurangi adalah jumlah blok `unsafe` mentah yang berulang, bug null/overflow/alignment, `static mut`, dan `Box::from_raw` yang memang bisa diganti konstruksi memory-safe murni!)*
- Menambah `#[allow(...)]` atau `.unwrap()`/`.expect()` di kode mana pun.

---

## 3. Pendekatan yang Dipertimbangkan (*Approaches*)

1. **Pendekatan 1 (Dipilih User): 4 Pilar Terukur — 0 `static mut` + RAII Worker Spawn + Typed `guest_mem` + Tutup Leak & `SmallVec` Hot-Path**
   - Menghilangkan seluruh `static mut`, mengganti 30+ `Box::into_raw`/`from_raw` worker dengan 1 abstraksi RAII, memusatkan ribuan operasi pointer mentah berulang ke primitive `guest_mem` teraudit (null-check + overflow-check + unaligned-safe), menutup 3 leak tabel + scratch cap + `SmallVec` di `dwrite`, tanpa mengganggu slab `ProcessHeap`.
   - **Trade-off:** Seimbang antara peningkatan keamanan memori nyata, penurunan kerumitan audit `unsafe`, penghematan RAM/alokasi, dan nol risiko stutter pada game 3D.
2. **Pendekatan 2 (Ditolak): Konservatif (Tanpa Perluasan Typed `guest_mem`)**
   - Hanya menghapus `static mut`, `Box::from_raw`, dan 3 leak memori tanpa menyederhanakan 2.269 blok `read`/`write`/`copy` pointer mentah di file bisnis Win32.
   - **Alasan ditolak:** Menyisakan ribuan blok `unsafe` berulang yang rawan salah alignment/null-check di modul Win32.
3. **Pendekatan 3 (Ditolak): Agresif + Reklamasi `MADV_DONTNEED` pada Slab `ProcessHeap`**
   - Menambahkan reklamasi halaman OS pada slab heap kosong saat `HeapFree`.
   - **Alasan ditolak:** Berisiko memicu soft page-fault stutter ulang saat UE4 streaming aset open-world.

---

## 4. Rancangan Detail 4 Pilar

### 4.1 Pilar 1 — 0 `static mut` di Seluruh Workspace (`ucrt_startup_math.rs`, `msvcrt/mod.rs`, & `ThreadContext`)
Target: Menghapus seluruh **14 `static mut`** di seluruh workspace (13 di `ucrt_startup_math.rs` + `STANDARD_IOB` di `msvcrt/mod.rs:166`):
1. **Slot pointer tunggal ABI (`CRT_ENVIRON_PTR`, `CRT_WENVIRON_PTR`, `CRT_PGMPTR`, `CRT_WPGMPTR`, `CRT_ARGV_PTR`, `CRT_WARGV_PTR`):**
   - Ganti menjadi `AtomicPtr<*mut u8>` / `AtomicPtr<*mut u16>` / `AtomicPtr<u8>` / `AtomicPtr<u16>`.
   - `AtomicPtr<T>` memiliki ukuran & alignment identik 8 byte dengan `*mut T` (dijamin oleh Rust std/core dan diverifikasi `const _: () = assert!(size_of::<AtomicPtr<u8>>() == 8)`), sehingga `__p__environ()`, `__p___argv()`, `__p__pgmptr()`, dst. dapat mengembalikan `ATOMIC.as_ptr()` tanpa `static mut` dan bebas data race pada inisialisasi!
2. **Array statis terinisialisasi sekali (`CRT_ARGV_ARR`, `CRT_WARGV_ARR`, `EMPTY_CHAR_PTRS`, `EMPTY_WCHAR_PTRS`, `CRT_TZNAME`, `SYS_ERRLIST_ARR`) & `STANDARD_IOB` (`msvcrt/mod.rs:166`):**
   - `SYS_ERRLIST_ARR`: sebenarnya read-only! Ganti dengan `struct SyncConstPtr(*const u8); unsafe impl Sync for SyncConstPtr {}` + `static SYS_ERRLIST_ARR: [SyncConstPtr; 1]`.
   - `CRT_ARGV_ARR`, `CRT_WARGV_ARR`, `EMPTY_CHAR_PTRS`, `EMPTY_WCHAR_PTRS`, `CRT_TZNAME`: simpan sebagai `[AtomicPtr<u8>; N]` / `[AtomicPtr<u16>; N]` (inisialisasi sekali dijaga `FutexLock<bool>` atau CAS 3-state `0=uninit, 1=initing, 2=ready` sehingga thread kedua menunggu inisialisasi selesai sebelum membaca, menghilangkan race condition yang selama ini ada pada `ARGV_INIT.swap(1)`!).
   - `STANDARD_IOB` (`msvcrt/mod.rs:166`): bungkus `[CrtFile; 3]` ke dalam `#[repr(transparent)] struct SyncCrtIob(UnsafeCell<[CrtFile; 3]>); unsafe impl Sync for SyncCrtIob {}` (mempertahankan alamat & stride ABI `__iob_func` / `is_standard_iob` yang identik tanpa `static mut`, dengan akses mutasi tetap melalui pointer raw yang tervalidasi).
3. **`CRT_TM_STATIC` (`localtime` / `gmtime`):**
   - Pindahkan buffer `[i32; 9]` ke field `crt_tm_buf: [i32; 9]` di dalam `ThreadContext` (per-thread TLS, persis seperti perilaku MSVC UCRT di Windows!). Jika dipanggil di luar `ThreadContext` (mis. unit test), fallback ke `static FALLBACK_TM: SyncTmCell` terlindungi `FutexLock`; dengan demikian `localtime`/`gmtime` pada game multi-thread menjadi 100% bebas data race dan bebas `static mut`!

### 4.2 Pilar 2 — Eliminasi `Box::into_raw`/`Box::from_raw` Manual pada Worker Thread (RAII Aman)
Target: Menggantikan **35+ blok `Box::into_raw`/`Box::from_raw` & rollback error** di **7 file**:
- `crates/linux-host/src/win32/kernel32/threadpool.rs` (16 titik: `TpWorkDispatch`, `TpTimerDispatch`, `TpWaitDispatch`, `TimerWorkerArgs`)
- `crates/linux-host/src/win32/kernel32/timer_wait.rs` (6 titik: `TimerWorkerArgs`, `WaitableTimerDispatch`)
- `crates/linux-host/src/win32/ws2_32/reactor.rs` (5 titik: `SocketReactorWorkerArgs`)
- `crates/linux-host/src/ipc/named_pipe/reactor.rs` (4 titik: `PipeReactorWorkerArgs`)
- `crates/linux-host/src/ipc/named_pipe/io.rs:44` & `crates/linux-host/src/ipc/named_pipe/mod.rs:329` (pasangan `PendingAccept` `Box::into_raw`/`Box::from_raw`)
- `crates/linux-host/src/win32/misc/winmm.rs` (4 titik: `MmTimerStartArgs`)

**Desain:**
- Tambahkan helper tunggal di `crates/linux-host/src/runtime/thread/manager.rs` (atau `spawner_helper.rs`):
  ```rust
  /// spawn_typed_worker - Meluncurkan thread pekerja guest dengan payload bertipe `T` secara RAII.
  ///
  /// Bila peluncuran thread gagal, `payload` otomatis dibebaskan oleh `Drop` tanpa kebocoran memori
  /// maupun `Box::from_raw` manual di pemanggil.
  pub(crate) fn spawn_typed_worker<T: Send + 'static>(
      payload: T,
      entry: fn(T) -> u32,
  ) -> Result<SpawnedWorker, Win32Error>
  ```
- Implementasi internalnya menggunakan **1** trampoline generik `extern "win64" fn typed_worker_trampoline<T>(raw: *mut u8) -> u32` dengan struct `WorkerEnvelope<T> { payload: T, entry: fn(T) -> u32 }` dan RAII guard `BoxedRawGuard<T>` yang otomatis memanggil `Box::from_raw` hanya jika spawn gagal (dan di-`mem::forget` tepat saat ownership berpindah ke OS thread).
- Seluruh 7 file di atas berubah menjadi panggilan Rust **100% safe (0 `unsafe` untuk manajemen memori payload)**!
- Audit tambahan pada `crates/linux-host/src/win32/ole_tls.rs` (termasuk memastikan cleanup saat `ThreadContext` drop agar tidak leak per-thread) dan `crates/linux-host/src/win32/crypt32/cert_store.rs`: verifikasi seluruh jalur `Drop`/cleanup tidak memiliki potensi leak maupun double-free. *(Catatan batas ukuran: bila Pilar 1 menyentuh `msvcrt/memory_io.rs` yang berada di 992 baris produksi, jaga agar tidak melebihi 1.000 baris.)*

### 4.3 Pilar 3 — Perluasan Typed `guest_mem` (Sound & Unaligned-Safe) & Pemusatan `DynamicLibrary::symbol_as`
1. **Perluasan `crates/linux-host/src/win32/guest_mem.rs` (dibangun di Wave 2):**
   - **Kontrak Soundness (keputusan desainer — bebas UB pointer unaligned):**
     - **Zero-copy slice borrowing hanya untuk `u8` (`align == 1`)** karena membangun `&[T]` / `&mut [T]` untuk `align_of::<T>() > 1` (`u16`, `u32`, struct) dari pointer Win64 tak ter-align adalah Undefined Behavior seketika di Rust:
       - `pub unsafe fn guest_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]>` (menolak `null` saat `len > 0` dan `len > isize::MAX as usize`)
       - `pub unsafe fn guest_bytes_mut<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]>`
     - **Seluruh tipe multi-byte `T: Copy` wajib melalui primitive unaligned-safe** (`read_unaligned` / `write_unaligned` / byte-level `copy_nonoverlapping`):
       - `pub unsafe fn read_opt<T: Copy>(ptr: *const T) -> Option<T>`
       - `pub unsafe fn write_opt<T>(ptr: *mut T, value: T) -> bool`
       - `pub unsafe fn zero_opt<T>(ptr: *mut T) -> bool`
       - `pub unsafe fn copy_to_guest<T: Copy>(dst: *mut T, dst_cap: usize, src: &[T]) -> usize` (overflow-checked `count * size_of::<T>()`)
       - `pub unsafe fn copy_from_guest<T: Copy>(src: *const T, dst: &mut [T]) -> bool` (overflow-checked, mengembalikan `false` bila `src.is_null()` dan `!dst.is_empty()`)
   - Seluruh fungsi tetap `pub unsafe fn` dengan `# Safety` eksplisit (tidak menyembunyikan kontrak raw-pointer, tidak menggabungkan blok `unsafe` secara artifisial).
   - **Cakupan migrasi Pilar 3 (16 file prioritas tertinggi):**
     - `linux-host/src/win32/msvcrt/{ucrt_sdk_ext, ucrt_ext_io, convert_locale, ucrt_startup_math, ucrt_sdk_scanf}.rs`
     - `linux-host/src/win32/ntdll/{mod, process_info}.rs`
     - `linux-host/src/win32/ntoskrnl/{wdm_core, wdm_ps_mm}.rs`
     - `linux-host/src/win32/advapi32/registry_api.rs`, `shell/shlwapi_path_reg.rs`, `ws2_32/socket.rs`, `dwrite/font_face.rs`
     - `wayland-runner/src/win32/{ole/oleaut32, input_api/dinput8/device, input_api/hid/mod}.rs`
   - **Metrik keberhasilan objektif Pilar 3 *(keputusan desainer)*:** Diukur dari **eliminasi operasi raw pointer mentah berulang** (`read`/`write`/`read_unaligned`/`write_unaligned`/`copy_nonoverlapping`/`from_raw_parts` langsung di luar `guest_mem`) pada ke-16 file prioritas tersebut (target: >=85% operasi scalar/buffer di 16 file termigrasi ke `guest_mem`, dengan blok `unsafe` tetap sesempit mungkin) — **bukan** menggabungkan blok `unsafe` demi memanipulasi angka.
2. **Pemusatan `transmute` FFI (`DynamicLibrary::symbol_as`) & Eliminasi `transmute` Non-Fn-Pointer:**
   - Audit seluruh 73+ blok `transmute` di kode produksi: pastikan **0** `transmute` dipakai untuk konversi integer/float/struct — termasuk mengganti **`crates/wayland-runner/src/win32/user32/overlay_ipc/mod.rs:103, 113`** (`OverlayInputEvent <-> [u8; 48]`) dengan serialisasi/deserialisasi little-endian eksplisit berbasis `windows_runtime::core::bytes` dari Wave 2!
   - Pada seluruh pemanggil `DynamicLibrary::symbol` di `crates/wayland-runner/src/` — termasuk `backend/{input/xkb, wayland/, audio/, net_crypto/, vulkan/}`, `win32/gdi32/canvas_font.rs`, dan **`win32/winhttp/transport.rs:117-150`** (15 simbol `libssl.so.3`) — sediakan 1 helper metode pada `DynamicLibrary` (`pub unsafe fn symbol_as<F: Copy>(&self, name: &str) -> Result<F, String>`) yang memverifikasi `const { core::mem::size_of::<F>() == core::mem::size_of::<*mut c_void>() }` sebelum `transmute_copy`, menggantikan puluhan `core::mem::transmute(lib.symbol(...)?.as_ptr())` mentah sambil mempertahankan ergonomika operator `?`.

### 4.4 Pilar 4 — Optimasi Memori & Tutup Kebocoran Tabel
1. **Tutup 3 Kebocoran Tabel Jangka Panjang:**
   - **GDI `font_table` (`crates/wayland-runner/src/win32/gdi32/{mod.rs, stubs.rs}`):** tambahkan `stubs::delete_font_handle(obj)` dan panggil di `gdi32_delete_object(obj)`.
   - **GDI `dc_clip_table` (`crates/wayland-runner/src/win32/gdi32/mod.rs` & `user32/{message_pump.rs, window.rs}`):** ekspor `pub(crate) fn delete_dc_clip(hdc: u64)` dari `gdi32/mod.rs` (meneruskan `stubs::delete_dc_clip`) dan panggil pada **ketiga** jalur pelepasan DC: (a) `user32_release_dc` (`message_pump.rs:770`), (b) eviksi saat kapasitas `MAX_TRACKED_DCS` terlampaui (`message_pump.rs:764`), dan (c) pembersihan `guard.dc_windows` pada `DestroyWindow` (`window.rs:643`), dengan tetap menjaga DC permanen `CS_OWNDC` bila ada.
   - **User32 `prop_store` (`crates/wayland-runner/src/win32/user32/{window.rs, stubs.rs}`):** tambahkan `stubs::cleanup_window_props(hwnd)` (`store.retain(|(h, _), _| *h != hwnd)`) dan panggil di `DestroyWindow`.
   - **Audit tambahan batas kapasitas:** pastikan `font_table`, `region_table`, `dc_clip_table`, dan `ssa_table` memiliki pembersihan deterministik dan bebas entri yatim (*orphan*).
2. **Pembatasan Scratch Buffer (`PREMUL_SCRATCH`):**
   - Di `crates/wayland-runner/src/win32/gdi32/canvas_ops.rs:191`: setelah operasi premultiply selesai, jika `buf.capacity() > 4 * 1024 * 1024` (4 MiB) dan frame terakhir membutuhkan `< 1 MiB` (atau pakai helper `shrink_if_oversized`), susutkan kembali via `buf.shrink_to(1024 * 1024)` agar thread tidak menahan ~33 MiB selamanya setelah satu kali fullscreen blit.
3. **`SmallVec` Inline-First di Hot-Path Font (`dwrite/truetype/`):**
   - Ganti alokasi `Vec` per-glyph di `crates/linux-host/src/win32/dwrite/truetype/cff.rs` (stack operand charstring CFF max 48 elemen → `SmallVec<[f32; 64]>`, subr call stack max 10 → `SmallVec<[...; 16]>`, kontur glyph kecil → `SmallVec<[...; 64]>`) dan `glyf.rs` (komponen/titik kontur glyph → `SmallVec`).
   - Dampak: menghilangkan ribuan alokasi heap kecil per detik saat CEF/UE4 merender teks UI.
4. **Aritmetika Indeks Piksel Checked (`overlay_ipc/consumer.rs:95`):**
   - Ganti aritmetika indeks piksel unchecked di `crates/wayland-runner/src/win32/user32/overlay_ipc/consumer.rs:95` (temuan review #16) dengan `checked_mul`/`checked_add` + pengecekan batas terhadap panjang buffer SHM sambil **mempertahankan semantik `read_volatile`** untuk pembacaan memori bersama lintas-proses agar 100% bebas out-of-bounds tanpa merusak sinkronisasi IPC.

---

## 5. Strategi Pengujian & Verifikasi (TDD + Gate `AGENTS.md`)

1. **Unit Tests (TDD RED → GREEN):**
   - **Pilar 1 (`ucrt_startup_math` & `msvcrt/mod.rs`):**
     - `ucrt_startup_argv_and_pgmptr_init_once_without_static_mut` (happy path + idempotent concurrent init + valid NUL termination).
     - `ucrt_localtime_isolated_per_thread_without_data_race` (dua thread memanggil `localtime` pada timestamp berbeda secara bersamaan tidak saling menimpa).
     - `msvcrt_standard_iob_preserves_abi_stride_without_static_mut` (`__iob_func` dan `is_standard_iob` untuk stdin/stdout/stderr).
   - **Pilar 2 (`spawn_typed_worker`):**
     - `spawn_typed_worker_drops_payload_on_spawn_error_and_transfers_on_success` (memakai `Arc<AtomicUsize>` drop counter untuk memastikan tepat 1 kali drop pada jalur sukses maupun jalur gagal!).
   - **Pilar 3 (`guest_mem` typed & `DynamicLibrary::symbol_as`):**
     - `guest_mem_typed_ops_reject_null_overflow_and_preserve_unaligned_values` (null ptr, `len * size_of` overflow, unaligned read/write pada buffer byte offset ganjil, `guest_bytes` menolak null & overflow, partial copy truncating safely to `dst_cap`).
   - **Pilar 4 (Memory Leak & `SmallVec` & `consumer.rs`):**
     - `gdi32_delete_object_removes_font_table_entry` (RED dulu: verifikasi `font_table` saat ini tidak berkurang saat `DeleteObject`, lalu GREEN setelah fix!).
     - `user32_destroy_window_cleans_up_prop_store_entries` (RED dulu: verifikasi `SetPropW` → `DestroyWindow` membocorkan `prop_store`, lalu GREEN!).
     - `gdi32_premul_scratch_shrinks_after_oversized_blit`.
     - `dwrite_cff_and_glyf_smallvec_paths_match_exact_raster_output` (happy path + spill ke heap pada glyph kompleks >64 titik).
     - `overlay_consumer_checked_pixel_indexing_handles_truncated_buffer`.
2. **Audit Statis Wajib:**
   - Grep `static mut` di seluruh `crates/` (non-test & test): **harus 0 hasil**.
   - Grep `Box::into_raw|Box::from_raw` di 7 file worker thread: **harus 0 hasil**.
   - Catat metrik perbandingan sebelum vs sesudah Wave 3: jumlah raw pointer op (`read_unaligned`/`write_unaligned`/`copy_nonoverlapping`/`from_raw_parts` langsung di luar `guest_mem`) pada 16 file prioritas (>=85% termigrasi), jumlah raw `dlsym` `transmute` di seluruh `crates/wayland-runner/src/` (**0** di luar `DynamicLibrary::symbol_as`), dan jumlah `transmute` non-fn-pointer (**0** di seluruh workspace, termasuk pasca penghapusan `overlay_ipc/mod.rs:103,113`).
3. **Gerbang Wajib `AGENTS.md`:**
   - `cargo clippy --workspace --all-targets -- -D warnings` = 0 warnings.
   - `cargo +nightly miri test -p portable-executable -p windows-runtime` = PASS penuh.
   - Seluruh unit & integration test workspace lulus (`wayland-runner -- --test-threads=1`).
4. **Verifikasi Live Game:**
   - Smoke test & pantau RSS memori pada WuWa DX11/DX12 (termasuk buka-tutup Notice Chromium berkali-kali untuk menguji cleanup `DestroyWindow`/`DeleteObject`), HSR, ZZZ, dan `dx12_smoke.exe`: 0 crash, 0 stutter regresi, RSS stabil.

---

## 6. Keputusan yang Ditinggalkan ke Builder (Implementer)
- Pembagian urutan commit per pilar (disarankan 4 commit terpisah sesuai 4 pilar agar setiap pilar mudah diverifikasi dan di-bisect).
- Penentuan tipe wrapper spesifik (`SyncConstPtr` vs `AtomicPtr`) untuk array `CRT_TZNAME` dan `EMPTY_*_PTRS` selama bebas `static mut`, fixed-width ABI identik, dan lulus `clippy -D warnings`.
- Pilihan kapasitas inline eksak `SmallVec` di `dwrite/truetype/{cff,glyf}.rs` (mis. 48/64/128) dengan memastikan ukuran stack frame tetap kecil (< 4 KiB per fungsi).
