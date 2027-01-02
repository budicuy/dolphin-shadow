// Copyright (c) budicuy by dolphin developer 2026
//! Helper pembacaan/penulisan string dan out-pointer memori guest Win64 teraudit (`unaligned`-safe, bounded).

use portable_executable::VirtualAddress;
use smallvec::SmallVec;
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

/// Batas maksimum panjang string guest yang dipindai untuk mencegah pembacaan tanpa akhir.
pub const MAX_GUEST_CSTR_LEN: usize = 32_768;

/// read_ansi_bytes - Membaca slice byte C-string ANSI hingga byte `\0` atau `max_len`.
///
/// # Parameters
/// - `ptr`: Pointer C-string guest (boleh null).
/// - `max_len`: Batas maksimum byte yang dipindai (dibatasi `MAX_GUEST_CSTR_LEN`).
///
/// # Returns
/// `Some(&[u8])` tanpa terminator `\0`, atau `None` bila `ptr` null.
///
/// # Safety
/// Bila non-null, `ptr` wajib readable hingga terminator `\0` atau `max_len.min(MAX_GUEST_CSTR_LEN)` byte.
///
/// # Context
/// Fungsi `no_std` tanpa alokasi heap; aman pada alamat unaligned karena memakai `u8`.
pub unsafe fn read_ansi_bytes<'a>(ptr: *const u8, max_len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let limit = max_len.min(MAX_GUEST_CSTR_LEN);
    let mut len = 0usize;
    while len < limit {
        // SAFETY: Kontrak caller menjamin byte `ptr.add(len)` readable sebelum terminator atau `limit`.
        if unsafe { ptr.add(len).read() } == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    // SAFETY: Seluruh rentang `[ptr, ptr + len)` telah dibaca dan valid selama lifetime `'a`.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// read_ansi_bytes_nul - Membaca C-string ANSI guest dan menolak buffer tanpa terminator `\0` dalam batas `max_len`.
///
/// # Parameters
/// - `ptr`: Pointer C-string guest (boleh null).
/// - `max_len`: Batas maksimum byte yang dipindai termasuk terminator `\0` (dibatasi `MAX_GUEST_CSTR_LEN`).
///
/// # Returns
/// `Some(&[u8])` tanpa terminator `\0`, atau `None` bila `ptr` null atau tidak ada `\0` sebelum `limit`.
///
/// # Safety
/// Sama seperti [`read_ansi_bytes`].
///
/// # Context
/// Dipakai pada API path/nama pipe yang wajib menolak string terlalu panjang atau tak terterminasi.
pub unsafe fn read_ansi_bytes_nul<'a>(ptr: *const u8, max_len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let limit = max_len.min(MAX_GUEST_CSTR_LEN);
    let mut len = 0usize;
    while len < limit {
        // SAFETY: Kontrak caller menjamin byte `ptr.add(len)` readable sebelum terminator atau `limit`.
        if unsafe { ptr.add(len).read() } == 0 {
            // SAFETY: Seluruh rentang `[ptr, ptr + len)` telah dibaca dan valid selama lifetime `'a`.
            return Some(unsafe { core::slice::from_raw_parts(ptr, len) });
        }
        len = len.saturating_add(1);
    }
    None
}

/// read_ansi_str - Membaca C-string ANSI guest dan memvalidasinya sebagai UTF-8 `&str`.
///
/// # Parameters
/// - `ptr`: Pointer C-string guest (boleh null).
/// - `max_len`: Batas maksimum byte yang dipindai.
///
/// # Returns
/// `Some(&str)` bila `ptr` non-null dan valid UTF-8, selain itu `None`.
///
/// # Safety
/// Sama seperti [`read_ansi_bytes`].
///
/// # Context
/// Fungsi `no_std` tanpa alokasi heap.
pub unsafe fn read_ansi_str<'a>(ptr: *const u8, max_len: usize) -> Option<&'a str> {
    // SAFETY: Meneruskan kontrak keselamatan dari pemanggil ke `read_ansi_bytes`.
    let bytes = unsafe { read_ansi_bytes(ptr, max_len) }?;
    core::str::from_utf8(bytes).ok()
}

/// read_wide_units - Membaca unit UTF-16LE guest secara `read_unaligned` hingga `0u16` atau `max_units`.
///
/// # Parameters
/// - `ptr`: Pointer UTF-16LE guest (boleh null dan boleh tidak selaras 2 byte).
/// - `max_units`: Batas maksimum code unit `u16` (dibatasi `MAX_GUEST_CSTR_LEN`).
///
/// # Returns
/// `Some(SmallVec<[u16; 260]>)` tanpa terminator nol, atau `None` bila `ptr` null.
///
/// # Safety
/// Bila non-null, `ptr` wajib readable hingga terminator `0u16` atau `max_units.min(MAX_GUEST_CSTR_LEN)` unit.
///
/// # Context
/// Memakai `read_unaligned` per unit sehingga bebas UB pada pointer Win64 ber-offset ganjil.
pub unsafe fn read_wide_units(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u16; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let limit = max_units.min(MAX_GUEST_CSTR_LEN);
    let mut units = SmallVec::<[u16; 256]>::new();
    let mut idx = 0usize;
    while idx < limit {
        // SAFETY: Kontrak caller menjamin unit `ptr.add(idx)` readable (bisa unaligned).
        let unit = unsafe { ptr.add(idx).read_unaligned() };
        if unit == 0 {
            break;
        }
        units.push(unit);
        idx = idx.saturating_add(1);
    }
    Some(units)
}

/// read_wide_units_nul - Membaca UTF-16LE guest dan menolak buffer tanpa terminator `0u16` dalam batas `max_units`.
///
/// # Parameters
/// - `ptr`: Pointer UTF-16LE guest (boleh null dan boleh tidak selaras 2 byte).
/// - `max_units`: Batas maksimum code unit `u16` termasuk terminator `0u16` (dibatasi `MAX_GUEST_CSTR_LEN`).
///
/// # Returns
/// `Some(SmallVec<[u16; 256]>)` tanpa terminator nol, atau `None` bila `ptr` null atau tidak ada `0u16` sebelum `limit`.
///
/// # Safety
/// Sama seperti [`read_wide_units`].
///
/// # Context
/// Memakai `read_unaligned` per unit sehingga aman pada pointer guest ber-offset ganjil.
pub unsafe fn read_wide_units_nul(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u16; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let limit = max_units.min(MAX_GUEST_CSTR_LEN);
    let mut units = SmallVec::<[u16; 256]>::new();
    let mut idx = 0usize;
    while idx < limit {
        // SAFETY: Kontrak caller menjamin unit `ptr.add(idx)` readable (bisa unaligned).
        let unit = unsafe { ptr.add(idx).read_unaligned() };
        if unit == 0 {
            return Some(units);
        }
        units.push(unit);
        idx = idx.saturating_add(1);
    }
    None
}

/// read_wide_utf8_nul - Membaca string UTF-16LE null-terminated ketat lalu mengonversinya ke UTF-8.
///
/// # Parameters
/// - `ptr`: Pointer UTF-16LE guest (boleh null).
/// - `max_units`: Batas maksimum code unit `u16` termasuk terminator `0u16`.
///
/// # Returns
/// `Some(SmallVec<[u8; 256]>)` UTF-8, atau `None` bila `ptr` null atau tidak menemukan `0u16` dalam batas.
///
/// # Safety
/// Sama seperti [`read_wide_units_nul`].
///
/// # Context
/// Mencegah pemotongan diam-diam pada nama pipe, path, maupun nama algoritma kripto.
pub unsafe fn read_wide_utf8_nul(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u8; 256]>> {
    // SAFETY: Meneruskan kontrak keselamatan dari pemanggil ke `read_wide_units_nul`.
    let units = unsafe { read_wide_units_nul(ptr, max_units) }?;
    Some(utf16le_to_utf8(&units))
}

/// read_wide_utf8 - Membaca string UTF-16LE null-terminated guest lalu mengonversinya ke UTF-8.
///
/// # Parameters
/// - `ptr`: Pointer UTF-16LE guest (boleh null).
/// - `max_units`: Batas maksimum code unit `u16`.
///
/// # Returns
/// `Some(SmallVec<[u8; 256]>)` UTF-8 (unpaired surrogate menjadi U+FFFD), atau `None` bila `ptr` null.
///
/// # Safety
/// Sama seperti [`read_wide_units`].
///
/// # Context
/// Memakai decoder `windows_runtime::core::unicode::utf16le_to_utf8` tanpa panic.
pub unsafe fn read_wide_utf8(ptr: *const u16, max_units: usize) -> Option<SmallVec<[u8; 256]>> {
    // SAFETY: Meneruskan kontrak keselamatan dari pemanggil ke `read_wide_units`.
    let units = unsafe { read_wide_units(ptr, max_units) }?;
    Some(utf16le_to_utf8(&units))
}

/// read_wide_slice_utf8 - Membaca tepat `unit_len` unit UTF-16LE secara `read_unaligned` ke UTF-8.
///
/// # Parameters
/// - `ptr`: Pointer buffer UTF-16LE guest (boleh null).
/// - `unit_len`: Jumlah unit `u16` yang dibaca (dibatasi `MAX_GUEST_CSTR_LEN`).
///
/// # Returns
/// `Some(SmallVec<[u8; 256]>)` UTF-8, atau `None` bila `ptr` null.
///
/// # Safety
/// Bila non-null, `ptr` wajib readable sepanjang `unit_len.min(MAX_GUEST_CSTR_LEN)` unit `u16`.
///
/// # Context
/// Aman terhadap pointer ber-offset ganjil dan unpaired UTF-16 surrogate.
pub unsafe fn read_wide_slice_utf8(ptr: *const u16, unit_len: usize) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let count = unit_len.min(MAX_GUEST_CSTR_LEN);
    let mut units = SmallVec::<[u16; 256]>::new();
    for idx in 0..count {
        // SAFETY: Kontrak caller menjamin `idx < count` unit readable.
        units.push(unsafe { ptr.add(idx).read_unaligned() });
    }
    Some(utf16le_to_utf8(&units))
}

/// read_unicode_string_utf8 - Membaca struct `UNICODE_STRING` Win64 (16 byte) ke UTF-8.
///
/// # Parameters
/// - `ustr_ptr`: Pointer ke `UNICODE_STRING` Win64 (`Length: u16` @0, `Buffer: u64` @8).
///
/// # Returns
/// `Some(SmallVec<[u8; 256]>)` UTF-8, atau `None` bila `ustr_ptr` null.
///
/// # Safety
/// Bila non-null, `ustr_ptr` wajib readable 16 byte dan field `Buffer` (bila non-null) valid sepanjang `Length` byte.
///
/// # Context
/// Fungsi `no_std` memakai `read_unaligned` pada header maupun isi buffer.
pub unsafe fn read_unicode_string_utf8(ustr_ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
    if ustr_ptr.is_null() {
        return None;
    }
    // SAFETY: `UNICODE_STRING` Win64 berukuran 16 byte (`Length` @0, `Buffer` @8).
    let (len_bytes, buf_addr) = unsafe {
        (
            ustr_ptr.cast::<u16>().read_unaligned(),
            ustr_ptr.add(8).cast::<u64>().read_unaligned(),
        )
    };
    if buf_addr == 0 || len_bytes == 0 {
        return Some(SmallVec::new());
    }
    let buf_usize = usize::try_from(buf_addr).ok()?;
    let buf_ptr = core::ptr::with_exposed_provenance::<u16>(buf_usize);
    // SAFETY: `Buffer` dan `Length` berasal dari kontrak `UNICODE_STRING` valid.
    unsafe { read_wide_slice_utf8(buf_ptr, usize::from(len_bytes / 2)) }
}

/// encode_utf16_nul - Mengonversi irisan byte UTF-8 menjadi UTF-16LE berakhiran `0u16`.
///
/// # Parameters
/// - `utf8`: Slice byte UTF-8 (byte invalid diperlakukan lossy lewat `core::str::from_utf8`).
///
/// # Returns
/// `SmallVec<[u16; 260]>` UTF-16LE yang selalu diakhiri `0u16`.
///
/// # Context
/// Inline-first hingga `MAX_PATH` (260 unit).
pub fn encode_utf16_nul(utf8: &[u8]) -> SmallVec<[u16; 256]> {
    let text = core::str::from_utf8(utf8).unwrap_or("");
    let encoded = utf8_to_utf16le(text);
    let mut out = SmallVec::<[u16; 256]>::with_capacity(encoded.len().saturating_add(1));
    out.extend_from_slice(&encoded);
    out.push(0);
    out
}

/// ansi_to_wide_nul - Mengonversi C-string ANSI guest menjadi UTF-16LE berakhiran `0u16`.
///
/// # Parameters
/// - `ptr`: Pointer C-string ANSI guest (boleh null).
///
/// # Returns
/// `Some(SmallVec<[u16; 260]>)` UTF-16LE NUL-terminated, atau `None` bila `ptr` null.
///
/// # Safety
/// Sama seperti [`read_ansi_bytes`].
///
/// # Context
/// Byte non-ASCII (`>= 0x80`) di-zero-extend setara Latin-1 agar tidak hilang saat bukan UTF-8.
pub unsafe fn ansi_to_wide_nul(ptr: *const u8) -> Option<SmallVec<[u16; 256]>> {
    // SAFETY: Meneruskan kontrak keselamatan dari pemanggil ke `read_ansi_bytes`.
    let bytes = unsafe { read_ansi_bytes(ptr, MAX_GUEST_CSTR_LEN) }?;
    let mut out = SmallVec::<[u16; 256]>::with_capacity(bytes.len().saturating_add(1));
    for &b in bytes {
        out.push(u16::from(b));
    }
    out.push(0);
    Some(out)
}

/// write_wide_from_utf8 - Menulis string UTF-8 ke buffer UTF-16LE guest dengan terminator NUL.
///
/// # Parameters
/// - `dst`: Pointer buffer tujuan UTF-16LE (boleh null saat query ukuran).
/// - `cap_units`: Kapasitas buffer dalam jumlah unit `u16`.
/// - `src`: Slice byte UTF-8 sumber.
///
/// # Returns
/// Jika `dst.is_null() || cap_units == 0`, mengembalikan jumlah unit yang dibutuhkan (termasuk NUL).
/// Jika menulis, mengembalikan jumlah unit karakter yang ditulis (tanpa NUL).
///
/// # Safety
/// Bila `!dst.is_null() && cap_units > 0`, `dst` wajib writable sepanjang `cap_units` unit `u16`.
///
/// # Context
/// Menulis memakai `write_unaligned` agar aman pada pointer guest unaligned.
pub unsafe fn write_wide_from_utf8(dst: *mut u16, cap_units: usize, src: &[u8]) -> usize {
    let text = core::str::from_utf8(src).unwrap_or("");
    let wide = utf8_to_utf16le(text);
    if dst.is_null() || cap_units == 0 {
        return wide.len().saturating_add(1);
    }
    let count = wide.len().min(cap_units.saturating_sub(1));
    for (idx, &unit) in wide.iter().take(count).enumerate() {
        // SAFETY: `idx < count < cap_units`, sehingga penulisan tetap dalam batas buffer.
        unsafe { dst.add(idx).write_unaligned(unit) };
    }
    // SAFETY: `count < cap_units`, ruang terminator NUL terjamin.
    unsafe { dst.add(count).write_unaligned(0) };
    count
}

/// write_out_u32 - Menulis `u32` ke out-pointer guest secara null-safe dan unaligned-safe.
///
/// # Parameters
/// - `ptr`: Out-pointer tujuan (no-op jika null).
/// - `val`: Nilai 32-bit yang ditulis.
///
/// # Safety
/// Bila non-null, `ptr` wajib writable 4 byte.
///
/// # Context
/// Helper umum out-parameter Win32.
pub unsafe fn write_out_u32(ptr: *mut u32, val: u32) {
    if !ptr.is_null() {
        // SAFETY: `ptr` non-null dan writable 4 byte sesuai kontrak caller.
        unsafe { ptr.write_unaligned(val) };
    }
}

/// write_out_u64 - Menulis `u64` ke out-pointer guest secara null-safe dan unaligned-safe.
///
/// # Parameters
/// - `ptr`: Out-pointer tujuan (no-op jika null).
/// - `val`: Nilai 64-bit yang ditulis.
///
/// # Safety
/// Bila non-null, `ptr` wajib writable 8 byte.
///
/// # Context
/// Helper umum out-parameter Win32.
pub unsafe fn write_out_u64(ptr: *mut u64, val: u64) {
    if !ptr.is_null() {
        // SAFETY: `ptr` non-null dan writable 8 byte sesuai kontrak caller.
        unsafe { ptr.write_unaligned(val) };
    }
}

/// guest_bytes - Membangun slice byte `&[u8]` guest secara bounded dan null-safe.
///
/// # Parameters
/// - `ptr`: Pointer byte guest (boleh null bila `len == 0`).
/// - `len`: Panjang buffer dalam byte (harus `<= isize::MAX`).
///
/// # Returns
/// `Some(&[])` bila `len == 0`, `Some(&[u8])` bila valid, atau `None` bila `ptr` null atau `len > isize::MAX`.
///
/// # Safety
/// Bila `len > 0`, `ptr` wajib menunjuk alokasi readable sepanjang `len` byte yang tidak dimutasi selama `'a`.
///
/// # Context
/// Peminjaman zero-copy hanya disediakan untuk `u8` (`align == 1`) agar bebas UB pointer tak ter-align.
pub unsafe fn guest_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize || ptr.addr().checked_add(len).is_none() {
        return None;
    }
    // SAFETY: `ptr` non-null, `len <= isize::MAX`, tidak wrap ruang alamat, dan readable selama `'a`.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// guest_bytes_mut - Membangun slice byte `&mut [u8]` guest secara bounded dan null-safe.
///
/// # Parameters
/// - `ptr`: Pointer byte guest (boleh null bila `len == 0`).
/// - `len`: Panjang buffer dalam byte (harus `<= isize::MAX`).
///
/// # Returns
/// `Some(&mut [])` bila `len == 0`, `Some(&mut [u8])` bila valid, atau `None` bila `ptr` null atau `len > isize::MAX`.
///
/// # Safety
/// Bila `len > 0`, `ptr` wajib menunjuk alokasi writable eksklusif sepanjang `len` byte selama `'a`.
///
/// # Context
/// Peminjaman zero-copy hanya disediakan untuk `u8` (`align == 1`) agar bebas UB pointer tak ter-align.
pub unsafe fn guest_bytes_mut<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() || len > isize::MAX as usize || ptr.addr().checked_add(len).is_none() {
        return None;
    }
    // SAFETY: `ptr` non-null, `len <= isize::MAX`, tidak wrap ruang alamat, dan eksklusif selama `'a`.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

/// read_opt - Membaca nilai `T: Copy` dari pointer guest secara null-safe dan unaligned-safe.
///
/// # Parameters
/// - `ptr`: Pointer sumber guest (boleh null dan boleh unaligned).
///
/// # Returns
/// `Some(T)` bila `ptr` non-null, selain itu `None`.
///
/// # Safety
/// Bila non-null, `ptr` wajib readable sepanjang `size_of::<T>()` byte terinisialisasi.
///
/// # Context
/// Menggunakan `read_unaligned` agar aman pada struktur/scalar Win64 ber-offset ganjil.
pub unsafe fn read_opt<T: Copy>(ptr: *const T) -> Option<T> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` non-null dan readable sepanjang `size_of::<T>()` sesuai kontrak caller.
    Some(unsafe { ptr.read_unaligned() })
}

/// write_opt - Menulis nilai `T` ke pointer guest secara null-safe dan unaligned-safe.
///
/// # Parameters
/// - `ptr`: Pointer tujuan guest (boleh null dan boleh unaligned).
/// - `value`: Nilai yang ditulis.
///
/// # Returns
/// `true` bila berhasil ditulis, `false` bila `ptr` null.
///
/// # Safety
/// Bila non-null, `ptr` wajib writable sepanjang `size_of::<T>()` byte.
///
/// # Context
/// Menggunakan `write_unaligned` agar aman pada struktur/scalar Win64 ber-offset ganjil.
pub unsafe fn write_opt<T>(ptr: *mut T, value: T) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: `ptr` non-null dan writable sepanjang `size_of::<T>()` sesuai kontrak caller.
    unsafe { ptr.write_unaligned(value) };
    true
}

/// zero_opt - Meng-nol-kan `size_of::<T>()` byte di pointer guest secara null-safe dan unaligned-safe.
///
/// # Parameters
/// - `ptr`: Pointer tujuan guest (boleh null dan boleh unaligned).
///
/// # Returns
/// `true` bila berhasil di-nol-kan, `false` bila `ptr` null.
///
/// # Safety
/// Bila non-null, `ptr` wajib writable sepanjang `size_of::<T>()` byte.
///
/// # Context
/// Menulis di level byte (`write_bytes`) sehingga bebas UB alignment.
pub unsafe fn zero_opt<T>(ptr: *mut T) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: `ptr` non-null dan writable sepanjang `size_of::<T>()` byte.
    unsafe { core::ptr::write_bytes(ptr.cast::<u8>(), 0, core::mem::size_of::<T>()) };
    true
}

/// copy_to_guest - Menyalin elemen dari slice `src` ke buffer guest secara unaligned-safe dan overflow-checked.
///
/// # Parameters
/// - `dst`: Pointer tujuan guest (boleh null dan boleh unaligned).
/// - `dst_cap`: Kapasitas buffer tujuan dalam jumlah elemen `T`.
/// - `src`: Slice sumber host.
///
/// # Returns
/// Jumlah elemen `T` yang disalin (`0` bila `dst` null, `dst_cap == 0`, `src` kosong, atau overflow).
///
/// # Safety
/// Bila `dst` non-null dan hasil `> 0`, `dst` wajib writable sepanjang `count * size_of::<T>()` byte
/// dan tidak bertumpuk dengan `src`.
///
/// # Context
/// Menyalin di level byte sehingga aman untuk pointer Win64 unaligned.
pub unsafe fn copy_to_guest<T: Copy>(dst: *mut T, dst_cap: usize, src: &[T]) -> usize {
    if dst.is_null() {
        return 0;
    }
    let elem_size = core::mem::size_of::<T>();
    if dst_cap
        .checked_mul(elem_size)
        .is_none_or(|b| b > isize::MAX as usize)
    {
        return 0;
    }
    let count = src.len().min(dst_cap);
    if count == 0 {
        return 0;
    }
    let Some(byte_len) = count.checked_mul(elem_size) else {
        return 0;
    };
    if byte_len > isize::MAX as usize || dst.addr().checked_add(byte_len).is_none() {
        return 0;
    }
    // SAFETY: `dst` non-null, `byte_len <= isize::MAX`, tidak wrap ruang alamat, dan disalin per byte.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr().cast::<u8>(), dst.cast::<u8>(), byte_len);
    }
    count
}

/// copy_from_guest - Menyalin elemen dari buffer guest ke slice `dst` secara unaligned-safe dan overflow-checked.
///
/// # Parameters
/// - `src`: Pointer sumber guest (boleh null bila `dst.is_empty()`).
/// - `dst`: Slice tujuan host.
///
/// # Returns
/// `true` bila `dst` kosong atau penyalinan berhasil; `false` bila `src` null atau overflow kapasitas.
///
/// # Safety
/// Bila `!dst.is_empty()` dan `src` non-null, `src` wajib readable sepanjang `dst.len() * size_of::<T>()` byte
/// dan tidak bertumpuk dengan `dst`.
///
/// # Context
/// Menyalin di level byte sehingga aman untuk pointer Win64 unaligned.
pub unsafe fn copy_from_guest<T: Copy>(src: *const T, dst: &mut [T]) -> bool {
    if dst.is_empty() {
        return true;
    }
    if src.is_null() {
        return false;
    }
    let Some(byte_len) = dst.len().checked_mul(core::mem::size_of::<T>()) else {
        return false;
    };
    if byte_len > isize::MAX as usize || src.addr().checked_add(byte_len).is_none() {
        return false;
    }
    // SAFETY: `src` non-null, `byte_len <= isize::MAX`, tidak wrap ruang alamat, dan disalin per byte.
    unsafe {
        core::ptr::copy_nonoverlapping(src.cast::<u8>(), dst.as_mut_ptr().cast::<u8>(), byte_len);
    }
    true
}

/// fn_addr_to_va - Mengonversi alamat fungsi host `usize` non-nol menjadi `VirtualAddress`.
///
/// # Parameters
/// - `addr`: Alamat fungsi mentah dari `(f as *const ()).addr()`.
///
/// # Returns
/// `Some(VirtualAddress)` bila `addr != 0` dan muat di `u64`, selain itu `None`.
///
/// # Context
/// Dipakai oleh resolver builtin dan makro `define_stub_resolver!`.
pub fn fn_addr_to_va(addr: usize) -> Option<VirtualAddress> {
    if addr == 0 {
        return None;
    }
    u64::try_from(addr).ok().map(VirtualAddress::new)
}

#[cfg(test)]
#[path = "guest_mem_tests.rs"]
mod tests;
