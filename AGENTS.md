# AGENTS.md — Aturan Permanen Workspace

Aturan ini wajib dipatuhi pada setiap perubahan kode, pengujian, dan dokumentasi di repositori ini.

## 1. Isolasi Repositori
- Seluruh pekerjaan berada di repositori ini. Dilarang memodifikasi repositori saudara (`dolphin-proton`).

## 2. Penamaan & Header Copyright
- Dilarang menggunakan kata `dolphin` atau `shadow` (case-insensitive) pada nama crate, modul, tipe, fungsi, maupun variabel internal. Pengecualian resmi hanya:
  - nama folder root repositori,
  - baris header copyright resmi, dan
  - nama binary publik `dolphin-shadow` pada `crates/wayland-runner/Cargo.toml`, teks `USAGE` CLI, path XDG default, serta path lookup binary pada integration/E2E test.
- Gunakan nama deskriptif lengkap tanpa singkatan kriptik pada nama crate, modul, dan API publik (`ntsync` diizinkan karena merupakan nama resmi driver kernel Linux).
- Setiap file `.rs` wajib diawali baris pertama persis:
  ```rust
  // Copyright (c) budicuy by dolphin developer 2026
  ```

## 3. Keamanan Memori & Lint Nol-Supresi
- `[workspace.lints.rust]` menegakkan `warnings = "deny"`, `dead_code = "deny"`, `unused = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`.
- `[workspace.lints.clippy]` menegakkan `all = "deny"`, `undocumented_unsafe_blocks = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`.
- `clippy.toml` menetapkan `too-many-arguments-threshold = 12` untuk mengakomodasi fungsi ABI Microsoft x64 tanpa atribut supresi.
- Dilarang menambahkan `#[allow(clippy::...)]`, `#[allow(dead_code)]`, `#![allow(...)]`, `.unwrap()`, maupun `.expect()` di kode produksi maupun test.
- Seluruh crate runtime adalah `#![no_std]` tanpa `std` maupun `libc` pada target non-test (integration test di `tests/*.rs` boleh memakai `std`). Utamakan `smallvec` inline-first untuk meminimalkan alokasi heap.

## 4. Gerbang Miri
- Seluruh crate logika bebas syscall (`portable-executable`, `windows-runtime`) wajib lulus `cargo +nightly miri test` tanpa Undefined Behavior, kebocoran memori, maupun pelanggaran provenance.

## 5. Standar Komentar Linux Kernel-Doc & `// SAFETY:`
- Setiap item publik dan fungsi internal non-trivial wajib memiliki dokumentasi terstruktur ala Linux kernel-doc:
  - Ringkasan satu baris: `/// nama_item - Ringkasan singkat.`
  - Penjelasan perilaku bila diperlukan.
  - Bagian `# Parameters`, `# Returns`, `# Errors` (bila mengembalikan `Result`), dan `# Context`.
- Setiap blok `unsafe` wajib memiliki komentar `// SAFETY:` tepat di atasnya yang menjelaskan invarian runtime konkret penjamin bebas Undefined Behavior.
- Offset biner non-trivial, asumsi memory ordering, dan aturan register ABI wajib memiliki komentar inline ringkas yang menjelaskan alasannya.

## 6. Standar Unit Test Ketat
- Wajib TDD: tulis test yang gagal terlebih dahulu sebelum menulis kode produksi; setiap perbaikan bug wajib diawali test reproduksi yang gagal.
- Wajib mencakup 3 jalur untuk setiap parser, tabel, konverter, dan handler:
  1. Happy path (aliran normal).
  2. Boundary / edge case (input kosong, batas kapasitas inline `SmallVec` dan jalur spill ke heap, overflow/underflow, alignment).
  3. Error path / input rusak (header terpotong, RVA di luar batas, handle tidak valid / double-close, unpaired UTF-16 surrogate).
- Pola penamaan wajib: `<komponen>_<skenario>_<hasil_diharapkan>`.
- Test harus deterministik dan terisolasi tanpa ketergantungan urutan maupun state global bersama.
- Gunakan `match` / `let ... else { panic!("konteks: ...") }` daripada `.unwrap()` atau `.expect()`.
- Unit test di `portable-executable` dan `windows-runtime` wajib lulus di bawah Miri; `linux-host` dan `executable-runner` diverifikasi terhadap kernel `/dev/ntsync` nyata dan fixture PE64.

## 7. Disiplin Tipe Data & ABI
- **Newtype Domain (`#[repr(transparent)]`):** Pisahkan konsep berbeda dengan newtype khusus (`RelativeVirtualAddress`, `FileOffset`, `VirtualAddress`, `Handle`, `NtStatus`, `Win32Error`, `FileDescriptor`, `NtSyncObjectId`). Jangan mengoper integer mentah (`u32`, `u64`, `usize`, `i32`) antar-domain.
- **Tipe Fixed-Width di Batas Biner & ABI:** Semua struct `#[repr(C)]` untuk header PE32+, TEB/PEB, argumen `ioctl /dev/ntsync`, struct syscall ABI, serta seluruh fungsi `extern "win64"` wajib memakai tipe fixed-width (`u8`, `u16`, `u32`, `u64`, `i32`, `i64`, tanpa `usize`/`isize`) dan menyertakan compile-time assertion (`const _: () = assert!(core::mem::size_of::<T>() == ...)` dan `core::mem::offset_of!` untuk field krusial).
- **Enum Pengganti Parameter `bool` Berderet:** Gunakan `enum` deskriptif pada API internal Rust (`EventResetMode`, `InitialEventState`, `EventSignalState`, `SymbolTraceMode`). Konversi dari flag integer Win32 dilakukan di lapisan tipis `extern "win64"`.
- **Konversi & Aritmetika Aman:** Hindari cast `as` yang berpotensi memotong bit atau menghilangkan tanda pada data input/PE; gunakan `TryFrom`, `from_le_bytes`/`to_le_bytes`, serta `checked_add`/`checked_sub`/`checked_mul`.
- **Tipe Ramah Miri & Stack-First:** Gunakan `NonNull<T>` / `NonZero*` bila nilai nol tidak valid, jaga strict provenance pointer (hindari round-trip `ptr as usize as *mut T`; gunakan `byte_add`/`byte_sub`/`align_offset`/`addr`), dan utamakan `[T; N]` atau `SmallVec<[T; N]>` dibanding alokasi heap.
- Jangan menambahkan lint `clippy::pedantic` yang memaksa pemakaian `#[allow(...)]`.

## 8. Disiplin Lingkup Target
- Sinkronisasi kernel: hanya `/dev/ntsync` (tanpa fallback Fsync/Esync).
- Target grafis masa depan: hanya Wayland (tanpa X11; tanpa stub Wayland kosong pada Milestone 0).

## 9. Disiplin Debugging & Profiling
Referensi metodologi: [The Rust Performance Book](https://nnethercote.github.io/perf-book/).
- Dilarang melakukan loop "patch `crash_handler.rs` → build release → tunggu 45 detik" untuk menebak alamat crash atau stack overflow.
- Wajib gunakan tool diagnostik yang sudah terpasang:
  - Runtime & symbol: `gdb`, `coredumpctl`, `strace`, `llvm-symbolizer`, `addr2line`, `perf`.
  - Analisis biner PE64 (terutama binary besar >100 MB): Python `pefile` + `capstone` (`python-capstone`) untuk disassemble cepat per-RVA/kontrol-alur, `rizin` untuk cross-reference (`axt`) string/simbol, dan `llvm-objdump`. Jangan menjalankan `llvm-objdump` penuh pada binary ratusan MB atau spawn GDB hanya untuk membaca 1 fungsi statis.
  - Otomasi UI Wayland (KDE Plasma) & bukti visual: `ydotool` (via `systemctl --user enable --now ydotool`) untuk simulasi klik/input dialog dan `/usr/bin/spectacle` untuk screenshot terverifikasi.
- Untuk live-attach `gdb -p <PID>` ke proses yang sedang hang/stuck tanpa restart dari awal, pastikan `kernel.yama.ptrace_scope = 0` selama sesi debugging (`sudo sysctl -w kernel.yama.ptrace_scope=0`).
- **Hygiene Child Process (`/proc/self/exe`):** child service/driver yang di-spawn ulang melalui `/proc/self/exe` muncul di Linux dengan `comm = "exe"`, bukan `dolphin-shadow`. Sebelum memulai run baru setelah `SIGKILL`/timeout, wajib bersihkan keduanya (`pkill -9 -x dolphin-shadow; pkill -9 -x exe`) agar tidak ada orphan service yang merusak koneksi IPC/pipe pada run berikutnya (utamakan `PR_SET_PDEATHSIG` untuk child helper proses).
- Aktifkan `debug = true` pada `[profile.release]` di `Cargo.toml` agar `llvm-symbolizer`/`gdb` langsung memetakan fungsi dan nomor baris Rust; untuk binary distribusi ramping bebas debuginfo, gunakan `[profile.dist]` (`cargo build --profile dist` / `scripts/package-release.sh`). Workspace menargetkan `-C target-cpu=x86-64-v3` (`.cargo/config.toml`), dan seluruh log debug runtime non-fatal bersifat opt-in penuh via `DEBUG_INFO=1`. Saat melacak call stack host Rust yang kompleks, gunakan `RUSTFLAGS="-C force-frame-pointers=yes"`.
- Untuk crash/stack overflow lintas kode host Rust dan modul PE x64 (`zf_cef.dll`, `GameAssembly.dll`, dll.):
  - Jangan mengandalkan scan qword mentah di stack atau perhitungan `pie_off` dari baris pertama `/proc/self/maps`.
  - Gunakan `gdb` (`set follow-fork-mode child`, live attach `gdb -p <PID>`, atau core dump `coredumpctl`) atau conditional breakpoint pada fungsi pemicu rekursi agar akar masalah ketemu dalam 1 run.
  - Untuk backtrace kode PE x64 di dalam loader (termasuk saat engine guest menangkap `SIGSEGV` via SEH/UEF sehingga log crash default kosong), utamakan unwind eksak berbasis `.pdata`/`.xdata` (`win64_rtl_virtual_unwind` + `RtlLookupFunctionEntry`) dibanding scan stack mentah.
  - Jika nanti memakai `perf` untuk profiling PE, tulis `/tmp/perf-<PID>.map` dari tabel export PE supaya simbol terbaca.
- Saat menyimpulkan penyebab crash, wajib cantumkan bukti eksak dari `gdb`/`llvm-symbolizer`/`capstone`/`rizin`/`.pdata` (nama fungsi + baris / RVA + siklus caller), bukan tebakan.
- Khusus Chromium/CEF (`ZFGameBrowser.exe`), manfaatkan flag logging bawaan bila perlu untuk menangkap error font/DWrite/sandbox secara langsung.

## 10. Arsitektur Direktori, Penamaan Domain/DLL, & Batas Ukuran File
- **Peta Direktori Kanonik (5 Crate Tetap):**
  - `crates/portable-executable/src/`: parser PE32+ `#![no_std]`.
  - `crates/windows-runtime/src/`: 5 domain `#![no_std]` (`core/`, `sync/`, `input/`, `net_crypto/`, `symbols/`).
  - `crates/linux-host/src/`: lapisan host (`debug/`, `platform/`, `runtime/`, `ipc/`) dan proyeksi ABI non-grafis (`win32/{handles.rs, guest_mem.rs, ntdll_syscalls.rs, ole_tls.rs, pe_export_image.rs, export_tables/, kernel32/, ntdll/, ntoskrnl/, advapi32/, msvcrt/, ws2_32/, crypt32/, dwrite/, shell/, misc/}`, dengan struct ABI & translasi Winsock2 terpisah di `ws2_32/abi.rs`).
  - `crates/executable-runner/`: runner statis `#![no_std]` dan suite E2E berdomain di `tests/`.
  - `crates/wayland-runner/src/`: adapter host (`cli/`, `debug.rs`, `launch_env.rs`, `doctor.rs`, `graphics_sync.rs`, `profile.rs`, `backend/{wayland, vulkan, audio, input, process, net_crypto}/`, dengan pump/dispatch/teardown Wayland terpisah di `backend/wayland/display_pump.rs`) dan proyeksi ABI grafis/input/COM (`win32/{user32/, gdi32/, gdiplus/, winhttp/, ole/, input_api/}`).
  - Seluruh sub-direktori modul memakai konvensi `<folder>/mod.rs` agar tiap subsistem dan DLL berdiri mandiri dalam satu folder (bukan pasangan `<nama>.rs` + `<nama>/`).
- **Satu Rumah Kanonik per DLL Windows:**
  - Satu DLL dilarang tersebar di beberapa folder berbeda dan wajib memiliki tepat satu resolver publik (`resolve_<dll>_symbol`).
  - DLL utama/kaya (> ~300 baris implementasi nyata) menempati `win32/<dll>/mod.rs`.
  - Keluarga DLL yang erat terkait menempati satu folder domain bersama (`msvcrt/`, `crypt32/`, `shell/`, `ole/`, `input_api/`).
  - DLL pendukung tipis/stub kecil dikelompokkan di `win32/misc/` dan dipromosikan ke folder `win32/<dll>/` sendiri apabila bertumbuh besar.
  - `vulkan-1.dll` tetap berada di `backend/vulkan/` karena menjembatani langsung `libvulkan.so.1` dan generator trampoline, dengan pendaftaran terpusat lewat `win32/mod.rs`.
- **Batas Ukuran File (Anti-*God-File*):**
  - Soft target: `<= 600` baris per file `.rs`.
  - Hard cap: `<= 1.000` baris kode produksi non-test per file `.rs` dan `<= 1.200` baris total file (termasuk `#[cfg(test)]`). Jika unit test membuat file melewati batas, test wajib dipisah ke `tests.rs` atau sub-folder `tests/` di dalam modul yang sama.
  - Satu-satunya pengecualian resmi adalah file hasil generator mesin yang mencantumkan `//! @generated by scripts/...` pada baris ke-2 (seperti `crates/wayland-runner/src/backend/vulkan/thunks.rs`).
- **Larangan Penamaan Historis & Spesifik Game:**
  - Dilarang menggunakan label historis (`wave*`, `m1..m9`, `phase*`, `round*`, `MILESTONE_*`) maupun nama judul game tertentu pada nama folder, file, modul, tipe, fungsi, konstanta, dan nama unit/E2E test di dalam `crates/`.
  - Pengecualian eksplisit: istilah resmi ABI audio Win32 (`WAVEFORMATEX`, `waveOut*`, `waveIn*`), nama teknologi generik (`cef`, `dxvk`, `wayland`, `vulkan`, `pipewire`, `xinput`, `dinput8`, `hid`, `wasapi`, `ntsync`), serta string literal path menuju `fixtures/windows-m*` atau direktori uji lokal disk.
- **Alur Baku Ekspansi Multi-Game (Menambah DLL / Subsistem Baru):**
  - Klasifikasikan apakah DLL murni non-grafis (`linux-host/src/win32/`) atau membutuhkan layanan host grafis/input/audio/TLS `std` (`wayland-runner/src/win32/`).
  - Alokasikan satu slot `BUILTIN_*_HANDLE` unik pada tabel sentral `linux_host::win32::handles` dan pastikan unit test keunikan lulus (jangan timpa slot `0x32` yang dicadangkan untuk `dwrite_module_handle()` berbasis PE64 stub 4 KiB valid).
  - Daftarkan 1 baris pada `register_core_builtins` atau `graphics_builtins` (pilih `OverrideDisk` vs `FallbackAfterDisk` sesuai kebutuhan redistributable game).
  - Tambahkan entri simbol dan ordinal ke katalog domain di `windows-runtime/src/symbols/`.
  - Wajib mengikuti siklus TDD (RED → GREEN), Miri (untuk `portable-executable` dan `windows-runtime`), serta `cargo clippy --workspace --all-targets -- -D warnings`.
