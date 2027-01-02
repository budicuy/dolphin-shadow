// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi intrinsik memori C-ABI (`memcpy`, `memmove`, `memset`, `memcmp`, `bcmp`, `strlen`) untuk `-nostdlib`.

use core::ffi::{c_char, c_void};

/// memcpy - Menyalin `count` byte dari `src` ke `dst` (tidak boleh tumpang tindih).
///
/// # Parameters
/// - `dst`: Pointer tujuan yang writable.
/// - `src`: Pointer sumber yang readable.
/// - `count`: Jumlah byte yang disalin.
///
/// # Returns
/// Pointer tujuan `dst`.
///
/// # Safety
/// Kedua rentang harus valid sepanjang `count` byte dan tidak saling tumpang tindih.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, count: usize) -> *mut c_void {
    if count == 0 {
        return dst;
    }
    // SAFETY: Pemanggil menjamin rentang valid sepanjang `count` byte dan tidak tumpang tindih.
    // `rep movsb` pada target `x86-64-v3` (ERMS/FSRM) menyalin di level ISA tanpa typed `u8` load
    // (aman bagi padding uninit & menjaga provenance) serta kebal dari lipatan LLVM `LoopIdiomRecognize`.
    unsafe {
        core::arch::asm!(
            "rep movsb",
            inout("rdi") dst => _,
            inout("rsi") src => _,
            inout("rcx") count => _,
            options(nostack, preserves_flags),
        );
    }
    dst
}

/// memmove - Menyalin `count` byte dari `src` ke `dst` dengan aman terhadap overlap.
///
/// # Parameters
/// - `dst`: Pointer tujuan yang writable.
/// - `src`: Pointer sumber yang readable.
/// - `count`: Jumlah byte yang disalin.
///
/// # Returns
/// Pointer tujuan `dst`.
///
/// # Safety
/// Kedua rentang harus valid sepanjang `count` byte.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(
    dst: *mut c_void,
    src: *const c_void,
    count: usize,
) -> *mut c_void {
    if count == 0 || dst.addr() == src.addr() {
        return dst;
    }
    if dst.addr() < src.addr() {
        // SAFETY: Penyalinan arah maju aman saat `dst < src`; `rep movsb` bebas UB padding uninit & rekursi LLVM.
        unsafe {
            core::arch::asm!(
                "rep movsb",
                inout("rdi") dst => _,
                inout("rsi") src => _,
                inout("rcx") count => _,
                options(nostack, preserves_flags),
            );
        }
    } else {
        // SAFETY: Penyalinan arah mundur aman saat `dst > src` meski rentang overlap; mulai dari byte `count - 1`
        // dengan `std; rep movsb; cld` (`cld` memulihkan Direction Flag ABI SysV sebelum kembali).
        unsafe {
            let dst_last = dst.cast::<u8>().add(count - 1);
            let src_last = src.cast::<u8>().add(count - 1);
            core::arch::asm!(
                "std",
                "rep movsb",
                "cld",
                inout("rdi") dst_last => _,
                inout("rsi") src_last => _,
                inout("rcx") count => _,
                options(nostack),
            );
        }
    }
    dst
}

/// memset - Mengisi `count` byte mulai dari `dst` dengan nilai byte rendah `value`.
///
/// # Parameters
/// - `dst`: Pointer tujuan yang writable.
/// - `value`: Nilai pengisi (dipakai 8-bit terendahnya).
/// - `count`: Jumlah byte yang diisi.
///
/// # Returns
/// Pointer tujuan `dst`.
///
/// # Safety
/// `dst` harus valid dan writable sepanjang `count` byte.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut c_void, value: i32, count: usize) -> *mut c_void {
    if count == 0 {
        return dst;
    }
    let byte = value.to_le_bytes()[0];
    // SAFETY: Pemanggil menjamin `dst` valid dan writable sepanjang `count` byte;
    // `rep stosb` memanfaatkan ERMS/FSRM pada `x86-64-v3` dan kebal dari rekursi LLVM.
    unsafe {
        core::arch::asm!(
            "rep stosb",
            inout("rdi") dst => _,
            in("al") byte,
            inout("rcx") count => _,
            options(nostack, preserves_flags),
        );
    }
    dst
}

/// memcmp - Membandingkan `count` byte secara leksikografis tak bertanda.
///
/// # Parameters
/// - `left`: Pointer buffer pertama.
/// - `right`: Pointer buffer kedua.
/// - `count`: Jumlah byte yang dibandingkan.
///
/// # Returns
/// Negatif bila `left < right`, nol bila sama, positif bila `left > right`.
///
/// # Safety
/// Kedua buffer harus valid dan readable sepanjang `count` byte.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(left: *const c_void, right: *const c_void, count: usize) -> i32 {
    let left_bytes = left.cast::<u8>();
    let right_bytes = right.cast::<u8>();
    let mut index = 0usize;
    while index < count {
        // SAFETY: Pemanggil menjamin kedua buffer valid sepanjang `count` byte; volatile mencegah lipatan rekursif LLVM.
        let (a, b) = unsafe {
            (
                left_bytes.add(index).read_volatile(),
                right_bytes.add(index).read_volatile(),
            )
        };
        if a != b {
            return i32::from(a) - i32::from(b);
        }
        index += 1;
    }
    0
}

/// bcmp - Memeriksa kesamaan `count` byte antara dua buffer.
///
/// # Parameters
/// - `left`: Pointer buffer pertama.
/// - `right`: Pointer buffer kedua.
/// - `count`: Jumlah byte yang dibandingkan.
///
/// # Returns
/// `0` bila seluruh byte sama, non-nol bila berbeda.
///
/// # Safety
/// Kedua buffer harus valid dan readable sepanjang `count` byte.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(left: *const c_void, right: *const c_void, count: usize) -> i32 {
    // SAFETY: Syarat keamanan identik dengan `memcmp`.
    unsafe { memcmp(left, right, count) }
}

/// strlen - Menghitung panjang string C null-terminated untuk target `-nostdlib` di bawah LTO penuh.
///
/// # Parameters
/// - `text`: Pointer string C null-terminated yang valid.
///
/// # Returns
/// Jumlah byte sebelum terminator `\0`.
///
/// # Safety
/// `text` harus non-null, valid, dan memiliki byte terminator `\0`.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(text: *const c_char) -> usize {
    let bytes = text.cast::<u8>();
    let mut len = 0usize;
    loop {
        // SAFETY: Pemanggil menjamin `text` valid dan null-terminated; `read_volatile` menjamin
        // LLVM `LoopIdiomRecognize` tidak melipat loop menjadi rekursi `strlen` pada LTO penuh.
        let byte = unsafe { bytes.add(len).read_volatile() };
        if byte == 0 {
            return len;
        }
        len += 1;
    }
}
