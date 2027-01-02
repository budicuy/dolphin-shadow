// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi intrinsik memori C-ABI (`memcpy`, `memmove`, `memset`, `memcmp`, `bcmp`) untuk `-nostdlib`.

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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, count: usize) -> *mut c_void {
    let dst_bytes = dst.cast::<u8>();
    let src_bytes = src.cast::<u8>();
    let mut index = 0usize;
    while index < count {
        // SAFETY: Pemanggil menjamin rentang valid dan tidak tumpang tindih sepanjang `count`.
        // `read_volatile`/`write_volatile` mencegah LLVM `LoopIdiomRecognize` melipat loop menjadi rekursi.
        unsafe {
            dst_bytes
                .add(index)
                .write_volatile(src_bytes.add(index).read_volatile());
        }
        index += 1;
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(
    dst: *mut c_void,
    src: *const c_void,
    count: usize,
) -> *mut c_void {
    let dst_bytes = dst.cast::<u8>();
    let src_bytes = src.cast::<u8>();
    if dst_bytes.addr() <= src_bytes.addr() {
        let mut index = 0usize;
        while index < count {
            // SAFETY: Penyalinan arah maju aman saat `dst <= src`; volatile mencegah lipatan rekursif LLVM.
            unsafe {
                dst_bytes
                    .add(index)
                    .write_volatile(src_bytes.add(index).read_volatile());
            }
            index += 1;
        }
    } else {
        let mut index = count;
        while index > 0 {
            index -= 1;
            // SAFETY: Penyalinan arah mundur aman saat `dst > src` meski rentang overlap; volatile mencegah lipatan rekursif LLVM.
            unsafe {
                dst_bytes
                    .add(index)
                    .write_volatile(src_bytes.add(index).read_volatile());
            }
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut c_void, value: i32, count: usize) -> *mut c_void {
    let dst_bytes = dst.cast::<u8>();
    let byte = value.to_ne_bytes()[0];
    let mut index = 0usize;
    while index < count {
        // SAFETY: Pemanggil menjamin `dst` valid dan writable sepanjang `count` byte; volatile mencegah lipatan rekursif LLVM.
        unsafe {
            dst_bytes.add(index).write_volatile(byte);
        }
        index += 1;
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
