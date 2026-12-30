# Dukungan Zenless Zone Zero (Jalur DX11 Bertahap) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Menutup 19 simbol impor OS statis pada biner inti Zenless Zone Zero (`UnityPlayer.dll` + `GameAssembly.dll`) beserta pendamping `SAFEARRAY`, memverifikasi seluruh gerbang kualitas, dan menjalankan `ZenlessZoneZero.exe` di jalur DX11 (`/tmp/zzz_live`) hingga `vkQueuePresentKHR` dan modal login Chromium/CEF tampil tanpa crash (dengan batas handoff ke pengguna untuk login/2FA/gameplay).

**Architecture:** Menambahkan satu slice katalog domain `#![no_std]` baru (`SystemCompat` / `SystemCompatOrdinal`) di `windows-runtime`, mendaftarkan `pdh.dll` pada slot `0x40` di `linux-host`, menempatkan 18 simbol OS lainnya serta 5 pendamping `SAFEARRAY` ke rumah DLL kanonik masing-masing di `linux-host` dan `wayland-runner` sesuai `AGENTS.md` §10, lalu melakukan verifikasi live DX11 terisolasi dengan penutupan gap iteratif berbasis TDD hanya untuk API yang terbukti aktif.

**Tech Stack:** Rust (`#![no_std]` pada 4 crate inti), Win64 ABI (`extern "win64"` + `core::arch::global_asm!`), `portable-executable`, `windows-runtime`, `linux-host`, `wayland-runner`, DXVK (`d3d11.dll`/`dxgi.dll`), Wayland, `cargo +nightly miri`, `clippy`, `mold`, `gdb`/`coredumpctl`.

**Spec:** [docs/superpowers/specs/2026-12-30-zenless-zone-zero-dx11-support-design.md](../specs/2026-12-30-zenless-zone-zero-dx11-support-design.md)

## Global Constraints

- Isolasi repositori: dilarang menyentuh `dolphin-proton`, `/mnt/SSD_Data/GAME/ZZZ/`, maupun `/mnt/SSD_Data/GAME/HSR/`.
- Jangan ubah atau hapus `/tmp/hsr_live/user_registry.bin`; gunakan prefix terisolasi `/tmp/zzz_live`.
- Tetap 5 crate di workspace; 4 crate inti `#![no_std]` tanpa `std`/`libc`/dependensi baru.
- Header baris 1 persis `// Copyright (c) budicuy by dolphin developer 2026` di setiap file `.rs`.
- Nol `#[allow(...)]`, nol `.unwrap()`/`.expect()`, `dead_code = "deny"`, `warnings = "deny"`, `// SAFETY:` di setiap blok `unsafe`.
- Semua struct ABI `#[repr(C)]` wajib memakai tipe fixed-width dan menyertakan compile-time `size_of` + `offset_of!` assertions.
- Batas ukuran file: soft `<= 600` baris, hard `<= 1.000` baris kode produksi non-test dan `<= 1.200` baris total.
- Nol label historis (`wave*`, `m1..m9`, `phase*`, `round*`) dan nol nama judul game di folder/file/simbol/test `crates/`.
- Slot `0x32` (`BUILTIN_DWRITE_HANDLE`) wajib tetap dicadangkan untuk stub PE64 4 KiB `dwrite.dll`.
- Urutan kunci mutex wajib tetap: `USER32_STATE -> GDI_BITMAP_TABLE -> EVDEV_HUB`.
- Nol penyebutan nama proyek emulasi terlarang di dokumentasi, komentar, maupun rencana.
- Disiplin debugging (§9 `AGENTS.md`): gunakan `gdb` (`set follow-fork-mode child`) / `coredumpctl`, dilarang loop menebak alamat crash lewat `crash_handler.rs`.
- Jangan push ke remote tanpa instruksi eksplisit pengguna.

## Review Focus

1. **`wsprintfA` dengan `> 2` argumen variadik pada stack Win64** — `r8`/`r9` wajib disimpan ke shadow space `[rsp+0x18]`/`[rsp+0x20]` tanpa pergeseran `rsp` sebelum meneruskan ke `user32_wvsprintf_a`, sehingga argumen ke-5+ di `[rsp+0x28]+` terbaca berurutan.
2. **`SafeArrayCreate` overflow ukuran & `lLbound` negatif** — perkalian dimensi/elemen yang meluap `u32`/`usize`, `cDims == 0` atau `> 64`, `iDim` di luar `1..=cDims`, dan `SafeArrayGetUBound` dengan `lLbound < 0` atau `cElements == 0` wajib aman tanpa panic/overflow.
3. **`ConvertStringSecurityDescriptorToSecurityDescriptorW` & `MakeAbsoluteSD` ownership/two-call sizing** — SD hasil alokasi wajib dapat dibebaskan dengan `LocalFree` (`PROCESS_HEAP_HANDLE`), dan `MakeAbsoluteSD` pada ukuran buffer `0`/kurang wajib menulis ukuran minimum dan mengembalikan `ERROR_INSUFFICIENT_BUFFER`.
4. **`PdhEnumObjectItemsW` two-call sizing & alignment `PDH_FMT_COUNTERVALUE`** — panggilan dengan buffer null / panjang `0` wajib mengembalikan `PDH_MORE_DATA` (`0x8000_07D2`), dan `PDH_FMT_COUNTERVALUE` wajib 16 byte (`CStatus` di offset `0`, union nilai di offset `8`).
5. **`QueryFullProcessImageNameA` in/out length & `EnumDisplaySettingsA` `DEVMODEA` 156 byte** — `lpdw_size` wajib memasukkan null terminator saat input dan mengecualikannya saat output sukses (`ERROR_INSUFFICIENT_BUFFER` bila tidak cukup); `EnumDisplaySettingsA` wajib menulis `DEVMODEA` (`156` byte, `dmSize = 156`), bukan `DEVMODEW` (`220` byte).

---

## Peta File

| File | Aksi | Tanggung Jawab |
|---|---|---|
| `crates/windows-runtime/src/symbols/types.rs` | Modify | Tambah varian `SymbolId::SystemCompat(u16)` dan `SymbolId::SystemCompatOrdinal(u16)`. |
| `crates/windows-runtime/src/symbols/catalog_browser_gui.rs` | Modify | Koreksi 3 `canonical_name` `oleaut32.dll` (`#16`, `#19`, `#20`). |
| `crates/windows-runtime/src/symbols/catalog_system_compat.rs` | Create | Katalog statis `17` simbol bernama + `2` ordinal baru (`ws2_32!#53`, `oleaut32!#15`). |
| `crates/windows-runtime/src/symbols/registry.rs` | Modify | Layer `SYSTEM_COMPAT_SYMBOLS` (`1.730`) dan `SYSTEM_COMPAT_ALL_ORDINALS` (`112`), arahkan `SymbolRegistry::full()` ke sana. |
| `crates/windows-runtime/src/symbols/mod.rs` & `tests.rs` | Modify | Export konstanta katalog baru dan test 3-jalur (keunikan, label `#16/#19/#20`, resolusi 19 simbol baru). |
| `crates/linux-host/src/win32/handles.rs` | Modify | Alokasi slot `0x40` (`BUILTIN_PDH_HANDLE`), `ALL_BUILTIN_HANDLES` `63 -> 64`. |
| `crates/linux-host/src/win32/misc/pdh.rs` | Create | Implementasi minimal aman `pdh.dll` (6 fungsi) + unit test. |
| `crates/linux-host/src/win32/misc/mod.rs` & `crates/linux-host/src/win32/mod.rs` | Modify | Re-export dan registrasi `"pdh.dll"` di `register_core_builtins`. |
| `crates/linux-host/src/win32/kernel32/sys_misc.rs` (atau `compat.rs`) | Modify | Implementasi 4 fungsi `kernel32.dll` (`QueryFullProcessImageNameA`, `GetNumaNodeProcessorMask`, `GetActiveProcessorGroupCount`, `SetThreadGroupAffinity`) + dispatch di `ext_path.rs` / `compat.rs` + test. |
| `crates/linux-host/src/win32/advapi32/security_sd.rs` | Create | Implementasi `LookupPrivilegeValueA`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, dan `MakeAbsoluteSD` + compile-time assert `SECURITY_DESCRIPTOR` (40 byte x64) + unit test. |
| `crates/linux-host/src/win32/advapi32/mod.rs` & `registry_api.rs` | Modify | Export dan dispatch 3 simbol `advapi32.dll`. |
| `crates/linux-host/src/win32/ws2_32/mod.rs` & `tests.rs` | Modify | Tambah `WSASocketA` dan ordinal `#53` (`getprotobyname`) berbasis tabel `PROTOENT` statis + test. |
| `crates/wayland-runner/src/win32/user32/abi.rs` | Modify | Tambah `DevModeALayout` (`156` byte) + compile-time `size_of`/`offset_of!` assertions. |
| `crates/wayland-runner/src/win32/user32/window.rs`, `dispatch.rs`, `stubs.rs` | Modify | Tambah `EnumDisplaySettingsA`, `MapVirtualKeyExA`, dan trampoline `global_asm!` `wsprintfA` menuju `user32_wvsprintf_a`. |
| `crates/wayland-runner/src/win32/user32/tests/ext.rs` | Modify | Test 3-jalur untuk `EnumDisplaySettingsA`, `MapVirtualKeyExA`, dan `wsprintfA` (0, 1–2 reg arg, >2 stack arg, batas 1024 byte). |
| `crates/wayland-runner/src/win32/ole/oleaut32.rs` & `tests.rs` | Modify | Implementasi `SAFEARRAY` x64 (32 byte) untuk `#15`, `#16`, `#17`, `#19`, `#20`, `#23`; perbarui test `count == 23` dan test `#17` berargumen valid. |

---

### Task 1: Katalog Simbol `SystemCompat` & Koreksi Label `oleaut32` di `windows-runtime`

**Files:**
- Modify: `crates/windows-runtime/src/symbols/types.rs:535-555`
- Modify: `crates/windows-runtime/src/symbols/catalog_browser_gui.rs:520-523`
- Create: `crates/windows-runtime/src/symbols/catalog_system_compat.rs`
- Modify: `crates/windows-runtime/src/symbols/registry.rs:340-355,500-515`
- Modify: `crates/windows-runtime/src/symbols/mod.rs`
- Modify: `crates/windows-runtime/src/symbols/tests.rs:537-595`

**Interfaces:**
- Produces:
  - `SymbolId::SystemCompat(u16)` (`0..17`) and `SymbolId::SystemCompatOrdinal(u16)` (`0..2`)
  - `SYSTEM_COMPAT_EXTRA_COUNT: usize = 17`
  - `SYSTEM_COMPAT_ORDINAL_COUNT: usize = 2`
  - `SYSTEM_COMPAT_EXTRA_SYMBOLS: [SymbolEntry; 17]`
  - `SYSTEM_COMPAT_ORDINALS: [OrdinalSymbolEntry; 2]`
  - `SYSTEM_COMPAT_SYMBOLS: [SymbolEntry; 1730]`
  - `SYSTEM_COMPAT_ALL_ORDINALS: [OrdinalSymbolEntry; 112]`
  - `SymbolRegistry::full()` mengembalikan `&SYSTEM_COMPAT_SYMBOLS` (`1.730`) dan `&SYSTEM_COMPAT_ALL_ORDINALS` (`112`) sambil membiarkan `FULL_SYMBOLS` (`1.713`) dan `FULL_ALL_ORDINALS` (`110`) utuh untuk kompatibilitas API publik lama.

- [ ] **Step 1: Tulis unit test yang gagal di `crates/windows-runtime/src/symbols/tests.rs`**

  Perbarui test `symbol_registry_full_...` (ubah angka ekspektasi `1713 -> 1730`, `110 -> 112`) dan tambahkan verifikasi resolusi seluruh 17 nama baru + 2 ordinal baru serta koreksi label `#16`/`#19`/`#20`:
  ```rust
  #[test]
  fn symbol_registry_system_compat_resolves_all_19_entries_and_fixes_oleaut_labels() {
      let registry = SymbolRegistry::full();
      assert_eq!(registry.entries().len(), 1730);
      assert_eq!(registry.ordinal_entries().len(), 112);
      for (dll, name) in [
          ("kernel32.dll", "QueryFullProcessImageNameA"),
          ("kernel32.dll", "GetNumaNodeProcessorMask"),
          ("kernel32.dll", "GetActiveProcessorGroupCount"),
          ("kernel32.dll", "SetThreadGroupAffinity"),
          ("user32.dll", "EnumDisplaySettingsA"),
          ("user32.dll", "MapVirtualKeyExA"),
          ("user32.dll", "wsprintfA"),
          ("advapi32.dll", "LookupPrivilegeValueA"),
          ("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorW"),
          ("advapi32.dll", "MakeAbsoluteSD"),
          ("ws2_32.dll", "WSASocketA"),
          ("pdh.dll", "PdhOpenQueryW"),
          ("pdh.dll", "PdhAddEnglishCounterW"),
          ("pdh.dll", "PdhCollectQueryData"),
          ("pdh.dll", "PdhGetFormattedCounterValue"),
          ("pdh.dll", "PdhEnumObjectItemsW"),
          ("pdh.dll", "PdhCloseQuery"),
      ] {
          assert!(registry.resolve(dll, name).is_some(), "missing {dll}!{name}");
      }
      assert_eq!(registry.resolve_ordinal("ws2_32.dll", 53), Some(SymbolId::SystemCompatOrdinal(0)));
      assert_eq!(registry.resolve_ordinal("oleaut32.dll", 15), Some(SymbolId::SystemCompatOrdinal(1)));
      let ord_name = |ord: u16| -> Option<&'static str> {
          registry
              .ordinal_entries()
              .iter()
              .find(|e| e.library == "oleaut32.dll" && e.ordinal == ord)
              .map(|e| e.canonical_name)
      };
      assert_eq!(ord_name(16), Some("SafeArrayDestroy"));
      assert_eq!(ord_name(19), Some("SafeArrayGetUBound"));
      assert_eq!(ord_name(20), Some("SafeArrayGetLBound"));
      assert_eq!(registry.resolve("pdh.dll", "NonExistentPdhFn"), None);
  }
  ```

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan**

  Run: `cargo test -p windows-runtime symbols::tests -- --nocapture`
  Expected: FAIL (varian `SymbolId::SystemCompatOrdinal` belum ada, count masih `1713`/`110`, label `#16/#19/#20` masih lama).

- [ ] **Step 3: Implementasikan perubahan katalog**

  1. Di `types.rs`, tambahkan `SystemCompat(u16)` dan `SystemCompatOrdinal(u16)` pada `SymbolId`.
  2. Di `catalog_browser_gui.rs:520-523`, ubah:
     - `#16`: `"SafeArrayDestroyData"` → `"SafeArrayDestroy"`
     - `#19`: `"SafeArrayGetLBound"` → `"SafeArrayGetUBound"`
     - `#20`: `"SafeArrayGetUBound"` → `"SafeArrayGetLBound"`
  3. Buat `catalog_system_compat.rs` berisi header copyright baris 1, `SYSTEM_COMPAT_EXTRA_SYMBOLS` (17 entri berurutan `SystemCompat(0..17)`), dan `SYSTEM_COMPAT_ORDINALS` (`ws2_32.dll!#53` `"getprotobyname"` → `SystemCompatOrdinal(0)`, `oleaut32.dll!#15` `"SafeArrayCreate"` → `SystemCompatOrdinal(1)`).
  4. Di `registry.rs`, susun `SYSTEM_COMPAT_SYMBOLS` (`FULL_SYMBOLS` + `SYSTEM_COMPAT_EXTRA_SYMBOLS`) dan `SYSTEM_COMPAT_ALL_ORDINALS` (`FULL_ALL_ORDINALS` + `SYSTEM_COMPAT_ORDINALS`) dengan pola `const fn` yang sama seperti lapisan sebelumnya; arahkan `SymbolRegistry::full()` ke kedua tabel baru tersebut (perbarui komentar doc `full()`).
  5. Re-export `SYSTEM_COMPAT_SYMBOLS`, `SYSTEM_COMPAT_ALL_ORDINALS` di `symbols/mod.rs` dan `lib.rs` hanya jika dipakai lintas crate.

- [ ] **Step 4: Jalankan unit test & Miri pada `windows-runtime`**

  Run: `cargo test -p windows-runtime symbols::tests && cargo +nightly miri test -p windows-runtime symbols::tests`
  Expected: PASS, 0 UB.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/windows-runtime/src/symbols/
  git commit -m "feat(windows-runtime): add system compat symbol catalog and fix oleaut32 SafeArray labels"
  ```

---

### Task 2: Slot `BUILTIN_PDH_HANDLE` (`0x40`) & Implementasi Minimal `pdh.dll`

**Files:**
- Modify: `crates/linux-host/src/win32/handles.rs`
- Create: `crates/linux-host/src/win32/misc/pdh.rs`
- Modify: `crates/linux-host/src/win32/misc/mod.rs`
- Modify: `crates/linux-host/src/win32/mod.rs`

**Interfaces:**
- Produces:
  - `linux_host::win32::handles::BUILTIN_PDH_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0040)`
  - `linux_host::win32::misc::pdh::resolve_pdh_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>`
  - Registrasi `"pdh.dll"` di `register_core_builtins(...)`

- [ ] **Step 1: Tulis unit test yang gagal di `crates/linux-host/src/win32/misc/pdh.rs` (`#[cfg(test)]`) dan perbarui assertion `handles.rs`**

  Uji di `handles.rs`: `ALL_BUILTIN_HANDLES.len() == 64` dan rentang `0x01..=0x40` (slot `0x32` tetap `BUILTIN_DWRITE_HANDLE`).
  Uji di `pdh.rs`:
  - `pdh_query_lifecycle_open_add_collect_format_close_succeeds`: `PdhOpenQueryW` menulis handle non-nol (`0`), `PdhAddEnglishCounterW` menulis counter handle non-nol (`0`), `PdhCollectQueryData` (`0`), `PdhGetFormattedCounterValue` mengisi `PdhFmtCounterValue { c_status: 0, value_u64: 0 }` (`0`), `PdhCloseQuery` (`0`).
  - `pdh_enum_object_items_w_two_call_sizing_returns_more_data_then_empty_multi_sz`: panggilan dengan `counter_list_size = 0` atau `instance_list_size = 0` mengembalikan `PDH_MORE_DATA` (`0x8000_07D2`) dan menulis ukuran minimal `2` (`u16` double-null); panggilan dengan buffer cukup menulis `[0, 0]` dan mengembalikan `0`.
  - `pdh_invalid_args_and_unknown_symbol_return_error_codes`: pointer null pada `OpenQuery`/`AddEnglishCounter`/`GetFormattedCounterValue` → `PDH_INVALID_ARGUMENT` (`0xC000_0BBD`); `PdhCloseQuery(0)` → `PDH_INVALID_HANDLE` (`0xC000_0BBC`); simbol tidak dikenal → `None`.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan**

  Run: `cargo test -p linux-host handles::tests pdh::tests`
  Expected: FAIL (`BUILTIN_PDH_HANDLE` / `misc::pdh` belum ada).

- [ ] **Step 3: Implementasikan `handles.rs`, `misc/pdh.rs`, `misc/mod.rs`, dan `win32/mod.rs`**

  Di `misc/pdh.rs`:
  - Define `#[repr(C)] pub struct PdhFmtCounterValue { pub c_status: u32, pub _pad: u32, pub value_u64: u64 }` dengan compile-time assertions: `size_of == 16`, `offset_of!(c_status) == 0`, `offset_of!(value_u64) == 8`.
  - Gunakan `AtomicU64` counter untuk handle query & counter sintetis non-nol (`0x0000_5044_0000_0001+`), dengan validasi non-nol pada `PdhAddEnglishCounterW`, `PdhCollectQueryData`, `PdhGetFormattedCounterValue`, dan `PdhCloseQuery`.
  - Implementasikan keenam fungsi `extern "win64"`:
    - `PdhOpenQueryW(data_source, user_data, query_out) -> u32`
    - `PdhAddEnglishCounterW(query, path, user_data, counter_out) -> u32`
    - `PdhCollectQueryData(query) -> u32`
    - `PdhGetFormattedCounterValue(counter, format, type_out, value_out) -> u32`
    - `PdhEnumObjectItemsW(data_source, machine, object, counter_buf, counter_len, instance_buf, instance_len, detail, flags) -> u32`
    - `PdhCloseQuery(query) -> u32`
  - Konstanta status PDH: `ERROR_SUCCESS = 0`, `PDH_MORE_DATA = 0x8000_07D2`, `PDH_INVALID_ARGUMENT = 0xC000_0BBD`, `PDH_INVALID_HANDLE = 0xC000_0BBC`.
  - Re-export `BUILTIN_PDH_HANDLE` dan `resolve_pdh_symbol` di `misc/mod.rs`; daftarkan `"pdh.dll"` di `register_core_builtins`.

- [ ] **Step 4: Jalankan test untuk memverifikasi lulus**

  Run: `cargo test -p linux-host handles::tests pdh::tests`
  Expected: PASS.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/win32/handles.rs crates/linux-host/src/win32/misc/pdh.rs crates/linux-host/src/win32/misc/mod.rs crates/linux-host/src/win32/mod.rs
  git commit -m "feat(linux-host): add BUILTIN_PDH_HANDLE slot 0x40 and minimal pdh.dll"
  ```

---

### Task 3: 4 Simbol `kernel32.dll` (`QueryFullProcessImageNameA`, NUMA & Processor Group Affinity)

**Files:**
- Modify: `crates/linux-host/src/win32/kernel32/sys_misc.rs` (314 baris — lega di bawah soft cap `600`)
- Modify: `crates/linux-host/src/win32/kernel32/ext_path.rs` (hanya tambah dispatch untuk `QueryFullProcessImageNameA` dan arahkan ke helper di `sys_misc.rs`)
- Modify: `crates/linux-host/src/win32/kernel32/tests/compat.rs` (atau `ext_tests.rs` — cek nama file di `kernel32/tests/`)

**Interfaces:**
- Consumes: `k32_query_full_process_image_name_w` (existing in `ext_path.rs`), konvensi 8 CPU / mask `0x00FF`, `win64_set_last_error`.
- Produces:
  - `k32_query_full_process_image_name_a(process: u64, flags: u32, exe_name: *mut u8, size_in_out: *mut u32) -> i32`
  - `k32_get_numa_node_processor_mask(node: u8, processor_mask: *mut u64) -> i32`
  - `k32_get_active_processor_group_count() -> u16`
  - `k32_set_thread_group_affinity(thread: u64, group_affinity: *const GroupAffinityLayout, previous: *mut GroupAffinityLayout) -> i32`
  - Ter-resolve lewat `resolve_kernel32_symbol(SymbolLookup::Name(...))`

- [ ] **Step 1: Tulis unit test yang gagal di `crates/linux-host/src/win32/kernel32/tests/`**

  Uji 3 jalur per fungsi:
  - `kernel32_query_full_process_image_name_a_happy_truncates_and_rejects_null`: buffer cukup menulis path ANSI null-terminated dan `*size` = panjang tanpa null; buffer kecil (mis. 4 byte) mengembalikan `0` dengan `GetLastError() == ERROR_INSUFFICIENT_BUFFER` (`122`); pointer null → `0` (`ERROR_INVALID_PARAMETER = 87`).
  - `kernel32_numa_and_group_count_return_single_node_mask_0xff`: `GetActiveProcessorGroupCount() == 1`; `GetNumaNodeProcessorMask(0, &mut mask)` → `1`, `mask == 0x00FF`; `node == 1` → `0`, `ERROR_INVALID_PARAMETER`; null `mask` → `0`.
  - `kernel32_set_thread_group_affinity_validates_group_zero_and_writes_previous`: `Group == 0` → `1` dan mengisi `previous` (`mask = 0x00FF`, `group = 0`); `Group == 1` → `0`, `ERROR_INVALID_PARAMETER`; null `group_affinity` → `0`.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan**

  Run: `cargo test -p linux-host kernel32_query_full_process_image_name_a kernel32_numa_and_group_count kernel32_set_thread_group_affinity`
  Expected: FAIL (simbol belum terdefinisi / belum ter-resolve).

- [ ] **Step 3: Implementasikan keempat fungsi di `sys_misc.rs` dan hubungkan dispatch di `ext_path.rs`**

  - Define `#[repr(C)] pub struct GroupAffinityLayout { pub mask: u64, pub group: u16, pub reserved: [u16; 3] }` dengan compile-time assertions `size_of == 16`, `offset_of!(mask) == 0`, `offset_of!(group) == 8`.
  - `k32_query_full_process_image_name_a`: alokasikan buffer stack `[u16; 1024]`, panggil `k32_query_full_process_image_name_w(process, flags, wide.as_mut_ptr(), &mut wide_len)`, konversi UTF-16 → ASCII/ANSI lossy (`u8::try_from(ch).unwrap_or(b'?')`), cek `len + 1 <= capacity`, tulis null-terminated dan perbarui `*size_in_out = len`.
  - Daftarkan 4 arm pada match resolver di `ext_path.rs` (atau `compat.rs` agar `ext_path.rs` tetap ringkas — `ext_path.rs` saat ini `899` baris).

- [ ] **Step 4: Jalankan test untuk memverifikasi lulus**

  Run: `cargo test -p linux-host kernel32`
  Expected: PASS.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/win32/kernel32/
  git commit -m "feat(linux-host): add QueryFullProcessImageNameA and NUMA/group affinity APIs"
  ```

---

### Task 4: 3 Simbol `advapi32.dll` & 2 Simbol `ws2_32.dll` (`WSASocketA` + `#53` `getprotobyname`)

**Files:**
- Create: `crates/linux-host/src/win32/advapi32/security_sd.rs`
- Modify: `crates/linux-host/src/win32/advapi32/mod.rs` & `registry_api.rs`
- Modify: `crates/linux-host/src/win32/ws2_32/mod.rs` & `tests.rs`

**Interfaces:**
- Consumes: `PROCESS_HEAP_HANDLE`, `win64_heap_alloc` / `win64_local_free`, `ws2_socket_w`, `ws2_set_last_error_value` (atau helper last-error existing di `ws2_32/mod.rs`).
- Produces:
  - `advapi32`: `LookupPrivilegeValueA`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `MakeAbsoluteSD` via `resolve_advapi32_symbol`.
  - `ws2_32`: `WSASocketA` dan ordinal `#53` (`getprotobyname`) via `resolve_ws2_32_symbol`.

- [ ] **Step 1: Tulis unit test yang gagal di `advapi32/security_sd.rs` dan `ws2_32/tests.rs`**

  - `advapi32_lookup_privilege_value_a_writes_nonzero_luid_and_checks_null`: null `luid_out` → `0`; valid `luid_out` → `1` dan LUID non-nol.
  - `advapi32_convert_sddl_allocates_freeable_descriptor_and_checks_null`: null `sd_out` atau null `sddl` → `0` (`ERROR_INVALID_PARAMETER`); valid → `1`, `*sd_out != 0`, `*sd_size == 40`, header revisi `== 1`, dan `LocalFree` (via `resolve_kernel32_symbol("LocalFree")`) mengembalikan null pointer (`0`).
  - `advapi32_make_absolute_sd_two_call_sizing_and_happy_path`: `p_self_relative_sd == null` → `0`; ukuran buffer `0` → `0`, `ERROR_INSUFFICIENT_BUFFER` (`122`), dan `*abs_sd_size == 40`; ukuran cukup (`>= 40`) → `1`, header revisi `== 1`, control mask valid, sub-komponen kosong (`0`).
  - `ws2_32_getprotobyname_ordinal_53_resolves_known_protocols_and_rejects_unknown`: `#53` untuk `b"tcp\0"` → `p_proto == 6`, `b"UDP\0"` → `17`, `b"icmp\0"` → `1`, `b"ip\0"` → `0`; `b"unknown\0"` dan null → null pointer.
  - `ws2_32_wsa_socket_a_delegates_and_closes_cleanly`: `WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, null, 0, 0)` mengembalikan socket valid lalu `closesocket == 0`; `af` invalid mengembalikan `INVALID_SOCKET`.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan**

  Run: `cargo test -p linux-host advapi32_lookup_privilege_value_a advapi32_convert_sddl advapi32_make_absolute_sd ws2_32_getprotobyname ws2_32_wsa_socket_a`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `security_sd.rs` dan tambahan di `ws2_32/mod.rs`**

  - `security_sd.rs`:
    - `#[repr(C)] pub struct SecurityDescriptorLayout { pub revision: u8, pub sbz1: u8, pub control: u16, pub owner: u64, pub group: u64, pub sacl: u64, pub dacl: u64 }` dengan compile-time assertions `size_of == 40`, `offset_of!(control) == 2`, `offset_of!(owner) == 8`, `offset_of!(dacl) == 32`.
    - `advapi32_convert_string_sd_to_sd_w`: alokasikan 40 byte lewat `crate::win32::kernel32::win64_heap_alloc(windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0, 0x0000_0008, 40)` (konsisten dengan `advapi32_convert_sid_to_string_sid_w`), tulis `revision = 1`, isi `*sd_size_out = 40` bila non-null.
    - `advapi32_make_absolute_sd`: validasi pointer wajib; jika `*lpdw_absolute_sd_size < 40` atau `p_absolute_sd.is_null()`, tulis `*lpdw_absolute_sd_size = 40`, `SetLastError(122)`, kembalikan `0`; jika cukup, tulis `SecurityDescriptorLayout { revision: 1, .. }` dan set ukuran sub-komponen yang non-null ke `0`, kembalikan `1`.
    - `advapi32_lookup_privilege_value_a`: validasi `luid_out`; tulis LUID stabil non-nol (`low_part = 1`, `high_part = 0` atau hash ringan non-nol) dan kembalikan `1`.
  - `ws2_32/mod.rs`:
    - `#[repr(C)] pub struct ProtoEntLayout { pub p_name: *const u8, pub p_aliases: *const *const u8, pub p_proto: i16, pub _pad: [u16; 3] }` dengan compile-time assertions `size_of == 24`, `offset_of!(p_aliases) == 8`, `offset_of!(p_proto) == 16`.
    - Tabel statis `Sync`-aman (wrapper `#[repr(transparent)] struct StaticProtoEnt(ProtoEntLayout)` + `// SAFETY:` immutable static) untuk `"ip"` (`0`), `"icmp"` (`1`), `"tcp"` (`6`), `"udp"` (`17`); null/unknown → set WSAHOST_NOT_FOUND (`11001`) dan return null.
    - `ws2_wsa_socket_a`: forward ke `ws2_socket_w(af, sock_type, protocol, core::ptr::null(), group, flags)` (abaikan `lp_protocol_info` ANSI bila null/standar).
    - Tambah arm `"WSASocketA"` dan ordinal `53 => (ws2_getprotobyname as *const ()).addr()`.

- [ ] **Step 4: Jalankan test untuk memverifikasi lulus**

  Run: `cargo test -p linux-host advapi32 ws2_32`
  Expected: PASS.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/linux-host/src/win32/advapi32/ crates/linux-host/src/win32/ws2_32/
  git commit -m "feat(linux-host): add advapi32 security descriptor APIs, WSASocketA, and getprotobyname"
  ```

---

### Task 5: 3 Simbol `user32.dll` (`EnumDisplaySettingsA`, `MapVirtualKeyExA`, `wsprintfA`)

**Files:**
- Modify: `crates/wayland-runner/src/win32/user32/abi.rs`
- Modify: `crates/wayland-runner/src/win32/user32/window.rs`
- Modify: `crates/wayland-runner/src/win32/user32/dispatch.rs`
- Modify: `crates/wayland-runner/src/win32/user32/stubs.rs`
- Modify: `crates/wayland-runner/src/win32/user32/tests/ext.rs`

**Interfaces:**
- Consumes: `user32_enum_display_settings_w`, `u32_map_virtual_key_ex_w`, `user32_wvsprintf_a` (semua sudah ada).
- Produces:
  - `DevModeALayout` (`156` byte, `dm_size` @ `36`, `dm_fields` @ `40`, `dm_bits_per_pel` @ `104`, `dm_pels_width` @ `108`, `dm_pels_height` @ `112`, `dm_display_frequency` @ `120`).
  - `EnumDisplaySettingsA`, `MapVirtualKeyExA`, `wsprintfA` ter-resolve melalui `resolve_user32_symbol`.

- [ ] **Step 1: Tulis unit test yang gagal di `crates/wayland-runner/src/win32/user32/tests/ext.rs`**

  - `user32_enum_display_settings_a_populates_devmode_a_156_and_validates_args`: `size_of::<DevModeALayout>() == 156`; `mode_num = u32::MAX` (`ENUM_CURRENT_SETTINGS`) mengisi `dm_size == 156`, `dm_bits_per_pel == 32`, `dm_pels_width > 0`, `dm_pels_height > 0`, `dm_display_frequency == 60`; mode tidak valid (`999`) → `0`; pointer null → `0`.
  - `user32_map_virtual_key_ex_a_matches_w_for_ascii_keys`: `MapVirtualKeyExA(b'A', MAPVK_VK_TO_VSC, 0)` sama dengan `MapVirtualKeyExW`; `MapVirtualKeyExA(0, ...)` → `0`.
  - `user32_wsprintf_a_handles_zero_reg_and_stack_variadic_args`: panggil lewat resolver `resolve_user32_symbol(SymbolLookup::Name("wsprintfA"))` (di-transmute ke signature Win64 variadik spesifik 0, 2, dan 5 argumen) memverifikasi:
    - 0 arg: `"hello"` → `"hello\0"` (`5`),
    - 2 arg (`r8`, `r9`): `"%s=%d"` dengan `"fps"`, `60` → `"fps=60\0"` (`6`),
    - 5 arg (2 register + 3 stack): `"%d-%d-%d-%d-%d"` dengan `(1, 2, 3, 4, 5)` → `"1-2-3-4-5\0"` (`9`),
    - null buffer → `0`, dan truncation aman di batas `1024` byte.

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan**

  Run: `cargo test -p win64-wayland-runner user32_enum_display_settings_a user32_map_virtual_key_ex_a user32_wsprintf_a`
  Expected: FAIL.

- [ ] **Step 3: Implementasikan `DevModeALayout`, `EnumDisplaySettingsA`, `MapVirtualKeyExA`, dan trampoline `wsprintfA`**

  - `abi.rs`: tambahkan `#[repr(C)] pub(super) struct DevModeALayout` dengan fixed-width fields dan compile-time assertions tepat (`size_of == 156`, `offset_of!(dm_size) == 36`, `offset_of!(dm_fields) == 40`, `offset_of!(dm_bits_per_pel) == 104`, `offset_of!(dm_pels_width) == 108`, `offset_of!(dm_pels_height) == 112`, `offset_of!(dm_display_frequency) == 120`).
  - `window.rs`: `user32_enum_display_settings_a(device_name: *const u8, mode_num: u32, dev_mode_out: *mut DevModeALayout) -> i32` menggunakan resolusi layar yang sama dengan `user32_enum_display_settings_w`.
  - `stubs.rs`: tambahkan `"EnumDisplaySettingsA"` dan `"MapVirtualKeyExA"` (`u32_map_virtual_key_ex_w` langsung karena `uCode` & `uMapType` identik untuk ASCII/scan-code).
  - `dispatch.rs`: tambahkan trampoline `core::arch::global_asm!` tanpa mengubah `rsp` (simbol `user32_wsprintf_a_entry`) yang menyimpan `r8`/`r9` ke shadow space caller lalu melompat langsung ke `user32_wvsprintf_a`:
    ```rust
    core::arch::global_asm!(
        ".globl user32_wsprintf_a_entry",
        "user32_wsprintf_a_entry:",
        "mov [rsp + 0x18], r8",
        "mov [rsp + 0x20], r9",
        "lea r8, [rsp + 0x18]",
        "jmp {target}",
        target = sym user32_wvsprintf_a,
    );
    ```
    *Catatan ABI:* `rcx` = `out_buf`, `rdx` = `fmt_ptr`, `[rsp+0x18]` = `arg1` (`r8`), `[rsp+0x20]` = `arg2` (`r9`), `[rsp+0x28]+` = `arg3+` di stack caller. Daftarkan `"wsprintfA" => (user32_wsprintf_a_entry as *const ()).addr()`.

- [ ] **Step 4: Jalankan test untuk memverifikasi lulus**

  Run: `cargo test -p win64-wayland-runner user32::tests::ext`
  Expected: PASS.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/wayland-runner/src/win32/user32/
  git commit -m "feat(wayland-runner): add EnumDisplaySettingsA, MapVirtualKeyExA, and wsprintfA trampoline"
  ```

---

### Task 6: `oleaut32.dll` `SafeArrayCreate` (`#15`) + Pendamping (`#16`, `#17`, `#19`, `#20`, `#23`)

**Files:**
- Modify: `crates/wayland-runner/src/win32/ole/oleaut32.rs`
- Modify: `crates/wayland-runner/src/win32/ole/tests.rs:190-220`

**Interfaces:**
- Consumes: `co_alloc` / `co_free` (existing in `ole/wasapi.rs`), katalog `oleaut32.dll` yang sudah dikoreksi label `#16`/`#19`/`#20` di Task 1.
- Produces:
  - `SafeArrayBoundLayout` (`8` byte: `c_elements: u32`, `l_lbound: i32`)
  - `SafeArrayLayout` (`32` byte x64: `c_dims: u16 @ 0`, `f_features: u16 @ 2`, `cb_elements: u32 @ 4`, `c_locks: u32 @ 8`, `_pad: u32 @ 12`, `pv_data: *mut u8 @ 16`, `rgsabound: [SafeArrayBoundLayout; 1] @ 24`)
  - Ordinal `#15` (`SafeArrayCreate`), `#16` (`SafeArrayDestroy`), `#17` (`SafeArrayGetDim`), `#19` (`SafeArrayGetUBound`), `#20` (`SafeArrayGetLBound`), `#23` (`SafeArrayAccessData`) ter-resolve lewat `resolve_oleaut32_symbol`.

- [ ] **Step 1: Perbarui `crates/wayland-runner/src/win32/ole/tests.rs` agar test gagal terlebih dahulu**

  - Ubah `assert_eq!(count, 22)` menjadi `assert_eq!(count, 23)`.
  - Hapus `assert_eq!(call_ord(17), 0)` (karena `#17` kini menerima `*const SafeArrayLayout`, bukan nol-argumen).
  - Tambahkan `oleaut32_safearray_lifecycle_1d_2d_negative_lbound_and_errors`:
    - `1D` (`VT_I4` = `3`, `cElements = 5`, `lLbound = 0`): `GetDim == 1`, `GetLBound(1) == 0`, `GetUBound(1) == 4`, `AccessData` non-null dan nol-inisialisasi, tulis/baca elemen, `UnaccessData == S_OK`, `Destroy == S_OK`.
    - `2D` (`VT_UI1` = `17`, bound `[(3, -2), (4, 1)]`): `GetDim == 2`, `GetLBound(1) == 1`, `GetUBound(1) == 4`, `GetLBound(2) == -2`, `GetUBound(2) == 0` (memverifikasi urutan `rgsabound` Win32 right-to-left: dimensi `iDim = 1` adalah `rgsabound[cDims - 1]`).
    - Error paths: `cDims == 0`, `cDims == 65`, `rgsabound == null`, `VT_EMPTY` (`0`), `VT_NULL` (`1`), `VT_ARRAY | VT_I4` (`0x2003`), `VT_BYREF | VT_I4` (`0x4003`), overflow elemen (`cElements = u32::MAX` pada 2D) → `null`.
    - `iDim == 0` atau `iDim > cDims` pada `GetLBound`/`GetUBound` → `DISP_E_BADINDEX` (`0x8002_000B`).
    - `cElements == 0` pada `GetUBound` → `l_lbound - 1` (atau `DISP_E_BADINDEX` bila underflow).
    - Null pointer pada `Destroy` → `S_OK`, `GetDim` → `0`, `GetLBound`/`GetUBound`/`AccessData` → `E_INVALIDARG` (`0x8007_0057`).

- [ ] **Step 2: Jalankan test untuk memverifikasi kegagalan**

  Run: `cargo test -p win64-wayland-runner ole::tests`
  Expected: FAIL (`count == 22 != 23`, ordinal `#15` belum ada, `#16/#17/#19/#20/#23` masih stub).

- [ ] **Step 3: Implementasikan `SAFEARRAY` x64 dan ke-6 ordinal di `oleaut32.rs`**

  - Tambah `SafeArrayBoundLayout` dan `SafeArrayLayout` lengkap dengan compile-time `size_of` + `offset_of!` assertions.
  - Helper `safearray_element_size(vt: u16) -> Option<u32>` untuk `VT` dasar: `VT_I1/UI1` (`1`), `VT_I2/UI2/BOOL` (`2`), `VT_I4/UI4/R4/INT/UINT/ERROR` (`4`), `VT_I8/UI8/R8/CY/DATE/BSTR/DISPATCH/UNKNOWN` (`8`), `VT_DECIMAL` (`16`), `VT_VARIANT` (`24`); tolak `VT_EMPTY`, `VT_NULL`, `VT_ARRAY`, `VT_BYREF`, atau bit tak valid.
  - `oa_safearray_create(vt: u16, c_dims: u32, rgsabound: *const SafeArrayBoundLayout) -> *mut SafeArrayLayout`: validasi `1..=64`, hitung total elemen & total byte dengan `checked_mul`, alokasikan descriptor `24 + c_dims * 8` dan data terinisialisasi nol lewat `co_alloc`.
  - `oa_safearray_destroy(psa)`: null → `S_OK`; non-null → bebaskan `pv_data` lalu `psa` via `co_free`, kembalikan `S_OK`.
  - `oa_safearray_get_dim(psa) -> u32`, `oa_safearray_get_lbound(psa, dim, out)`, `oa_safearray_get_ubound(psa, dim, out)` (indeks `rgsabound[c_dims - dim]`, cek overflow `l_lbound + (c_elements - 1)`), dan perbarui `oa_safearray_access_data(psa, out)` untuk mengembalikan `(*psa).pv_data`.
  - Perbarui match di `resolve_oleaut32_symbol`: `15`, `16`, `17`, `19`, `20`, `23`.

- [ ] **Step 4: Jalankan test untuk memverifikasi lulus**

  Run: `cargo test -p win64-wayland-runner ole::tests`
  Expected: PASS.

- [ ] **Step 5: Commit**

  ```bash
  git add crates/wayland-runner/src/win32/ole/oleaut32.rs crates/wayland-runner/src/win32/ole/tests.rs
  git commit -m "feat(wayland-runner): implement SafeArrayCreate and companion oleaut32 ordinals"
  ```

---

### Task 7: Verifikasi Gerbang Workspace & Audit Statis ZZZ

**Files:** (tidak ada perubahan kode kecuali bila gerbang menemukan error)

- [ ] **Step 1: Jalankan Clippy seluruh workspace**

  Run: `cargo clippy --workspace --all-targets -- -D warnings`
  Expected: 0 warnings, 0 errors.

- [ ] **Step 2: Jalankan Miri pada crate logika murni**

  Run: `cargo +nightly miri test -p portable-executable -p windows-runtime`
  Expected: PASS, 0 UB, 0 leak.

- [ ] **Step 3: Jalankan seluruh test workspace (termasuk regresi HSR E2E)**

  Run: `cargo test --workspace -- --test-threads=1`
  Expected: 0 failed.

- [ ] **Step 4: Build release dengan `mold` dan verifikasi binary statis**

  Run: `RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release --workspace && readelf -d target/release/win64-runner`
  Expected: Finished tanpa error; `win64-runner` tetap statis murni tanpa dynamic section.

- [ ] **Step 5: Audit `inspect` pada biner inti ZZZ**

  Run:
  ```bash
  ./target/release/win64-wayland-runner inspect /mnt/SSD_Data/GAME/ZZZ/UnityPlayer.dll | grep '\[MISSING\]' || echo "UNITY_0_MISSING"
  ./target/release/win64-wayland-runner inspect /mnt/SSD_Data/GAME/ZZZ/GameAssembly.dll | grep '\[MISSING\]' || echo "GAMEASSEMBLY_0_MISSING"
  ```
  Expected: `UNITY_0_MISSING` dan `GAMEASSEMBLY_0_MISSING`.

---

### Task 8: Uji Live DX11 Terisolasi (`/tmp/zzz_live`) & Penutupan Gap Iteratif

**Files:** (kode baru hanya ditambahkan bila log live membuktikan plugin/API ekstra aktif, wajib TDD per item)

- [ ] **Step 1: Pastikan `/tmp/zzz_live` siap tanpa menyentuh `/tmp/hsr_live`**

  Run: `ls -la /tmp/zzz_live/drive_c/windows/system32/ /tmp/hsr_live/user_registry.bin`
  Expected: `d3d11.dll` dan `dxgi.dll` ada di `/tmp/zzz_live/drive_c/windows/system32/`; `/tmp/hsr_live/user_registry.bin` utuh.

- [ ] **Step 2: Jalankan `ZenlessZoneZero.exe -force-d3d11` dan tangkap log ke scratch**

  Run (arahkan log ke direktori scratch percakapan):
  ```bash
  WAYLAND_DISPLAY=wayland-1 \
  XDG_RUNTIME_DIR=/run/user/1000 \
  DISPLAY=:0 \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
  DXVK_HUD=devinfo,fps,frametimes,submissions,drawcalls,pipelines,memory,cs,gpuload \
  ./target/release/win64-wayland-runner run \
    --prefix=/tmp/zzz_live \
    --drive=D=/mnt/SSD_Data/GAME/ZZZ \
    --emulate-parent-process=steam.exe \
    --block-first-net-req \
    --stub-wintrust \
    --driver-mode=safe \
    -- /mnt/SSD_Data/GAME/ZZZ/ZenlessZoneZero.exe -force-d3d11 \
    > <scratch>/zzz_dx11_live.log 2>&1
  ```
  Cek checkpoint log untuk:
  - Inisialisasi DXVK `D3D11` dan `[VISUAL] vkQueuePresentKHR` aktif.
  - Kemunculan proses/jendela login Chromium/CEF (`ZFGameBrowser.exe`).
  - Tidak ada `SIGSEGV`, `SIGBUS`, `SIGABRT`, maupun `panic`.

- [ ] **Step 3: Tangani gap runtime atau picu Gerbang Pivot DX12**

  - Jika muncul crash atau impor/DLL ekstra yang benar-benar dimuat (mis. `qwave.dll`, `msvfw32.dll`, `WaitOnAddress`/`WakeByAddress*`, `HID`/`CFGMGR32`, `MSVCP140`), diagnosa dalam 1 run dengan `gdb` (`set follow-fork-mode child`) atau `coredumpctl` sesuai `AGENTS.md` §9, lalu perbaiki via siklus **TDD (RED → GREEN)** dan commit terpisah per perbaikan.
  - Jika log membuktikan salah satu kriteria **Gerbang Pivot DX12** (spec §7.3: mengabaikan `-force-d3d11` dan memaksa `d3d12.dll`, atau shader/fitur wajib D3D12), **stop** patch DX11, laporkan bukti log eksak, dan buka brainstorming backend DX12.

- [ ] **Step 4: Handoff verifikasi pasca-login ke pengguna**

  Setelah `vkQueuePresentKHR` (DXVK `D3D11`) dan jendela/modal login Chromium/CEF berjalan stabil tanpa crash:
  - Verifikasi ulang `/tmp/hsr_live/user_registry.bin` tidak berubah.
  - Laporkan bukti log eksak dan minta pengguna melakukan verifikasi manual: login akun/2FA/CAPTCHA, ketajaman font, masuk world/combat, audio PipeWire, dan gamepad fisik.
