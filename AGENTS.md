# AGENTS.md — Aturan Permanen Workspace

Aturan ini wajib dipatuhi pada setiap perubahan kode, pengujian, dan dokumentasi di repositori ini.

## 1. Isolasi Repositori
- Seluruh pekerjaan berada di repositori ini. Dilarang memodifikasi repositori saudara (`dolphin-proton`).

## 2. Penamaan & Header Copyright
- Dilarang menggunakan kata `dolphin` atau `shadow` (case-insensitive) pada nama crate, modul, tipe, fungsi, variabel, nama binary, `Cargo.toml`, maupun output CLI. Satu-satunya pengecualian adalah nama folder root repositori dan baris header copyright resmi.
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
- Wajib gunakan tool diagnostik yang sudah terpasang (`gdb`, `coredumpctl`, `strace`, `llvm-symbolizer`, `addr2line`, `llvm-objdump`, `pefile`). Jika butuh profiling CPU/flamegraph nanti, cek dulu apakah `perf`/`samply` terpasang.
- Aktifkan `debug = true` pada `[profile.release]` di `Cargo.toml` agar `llvm-symbolizer`/`gdb` langsung memetakan fungsi dan nomor baris Rust. Saat melacak call stack host Rust yang kompleks, gunakan `RUSTFLAGS="-C force-frame-pointers=yes"`.
- Untuk crash/stack overflow lintas kode host Rust dan modul PE x64 (`zf_cef.dll`, `GameAssembly.dll`, dll.):
  - Jangan mengandalkan scan qword mentah di stack atau perhitungan `pie_off` dari baris pertama `/proc/self/maps`.
  - Gunakan `gdb` (`set follow-fork-mode child` atau attach/core dump `coredumpctl`) atau conditional breakpoint pada fungsi pemicu rekursi agar akar masalah ketemu dalam 1 run.
  - Untuk backtrace kode PE x64 di dalam loader, utamakan unwind eksak berbasis `.pdata`/`.xdata` (`win64_rtl_virtual_unwind` + `RtlLookupFunctionEntry`) dibanding scan stack mentah.
  - Jika nanti memakai `perf` untuk profiling PE, tulis `/tmp/perf-<PID>.map` dari tabel export PE supaya simbol terbaca.
- Saat menyimpulkan penyebab crash, wajib cantumkan bukti eksak dari `gdb`/`llvm-symbolizer`/`.pdata` (nama fungsi + baris / RVA + siklus caller), bukan tebakan.
- Khusus Chromium/CEF (`ZFGameBrowser.exe`), manfaatkan flag logging bawaan bila perlu untuk menangkap error font/DWrite/sandbox secara langsung.
