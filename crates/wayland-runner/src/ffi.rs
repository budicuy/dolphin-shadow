// Copyright (c) budicuy by dolphin developer 2026
//! Binding glibc minimal (`dlopen`/`dlsym`/`dlclose` dan `pthread_*`) tanpa crate eksternal.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::NonNull;
use std::ffi::CString;

/// Flag `dlopen`: selesaikan seluruh simbol saat pemuatan.
pub const RTLD_NOW: c_int = 2;
/// Flag `dlopen`: batasi visibilitas simbol pada modul lokal.
pub const RTLD_LOCAL: c_int = 0;

/// Tipe opaque `pthread_t` pada glibc Linux x86-64.
pub type PthreadT = usize;

const _: () = assert!(core::mem::size_of::<PthreadT>() == 8);

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
    fn pthread_create(
        thread: *mut PthreadT,
        attr: *const c_void,
        start_routine: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: PthreadT, retval: *mut *mut c_void) -> c_int;
    fn pthread_exit(retval: *mut c_void) -> !;
    #[cfg(test)]
    fn pthread_self() -> PthreadT;
}

/// DynamicLibrary - Wrapper RAII untuk shared library Linux via `dlopen`.
pub struct DynamicLibrary {
    handle: NonNull<c_void>,
}

// SAFETY: Handle `dlopen` glibc aman dibagikan antar-thread untuk resolusi simbol baca-saja.
unsafe impl Send for DynamicLibrary {}
// SAFETY: Resolusi simbol `dlsym` aman dipanggil secara konkuren setelah `dlopen`.
unsafe impl Sync for DynamicLibrary {}

impl DynamicLibrary {
    /// open - Membuka shared library dengan `RTLD_NOW | RTLD_LOCAL`.
    ///
    /// # Parameters
    /// - `soname`: Nama berkas shared library (mis. `"libwayland-client.so.0"`).
    ///
    /// # Returns
    /// `Ok(DynamicLibrary)` jika berhasil dimuat.
    ///
    /// # Errors
    /// Mengembalikan pesan error dari `dlerror()` bila library gagal dimuat.
    pub fn open(soname: &str) -> Result<Self, String> {
        let c_name = CString::new(soname).map_err(|_| format!("invalid soname: {soname}"))?;
        // SAFETY: `c_name` valid dan null-terminated.
        let raw = unsafe { dlopen(c_name.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        match NonNull::new(raw) {
            Some(handle) => Ok(Self { handle }),
            None => {
                // SAFETY: `dlerror` mengembalikan pointer pesan statis atau null.
                let err_ptr = unsafe { dlerror() };
                if err_ptr.is_null() {
                    Err(format!("dlopen failed for {soname}"))
                } else {
                    // SAFETY: `err_ptr` non-null dan diakhiri byte null oleh glibc.
                    let msg = unsafe { CStr::from_ptr(err_ptr) }.to_string_lossy();
                    Err(format!("dlopen failed for {soname}: {msg}"))
                }
            }
        }
    }

    /// symbol - Mencari alamat simbol C/data di dalam shared library ini.
    ///
    /// # Parameters
    /// - `name`: Nama simbol ASCII yang diakhiri null secara internal.
    ///
    /// # Returns
    /// `Ok(NonNull<c_void>)` jika simbol ditemukan dan non-null.
    ///
    /// # Errors
    /// Mengembalikan pesan error jika simbol tidak ditemukan.
    pub fn symbol(&self, name: &str) -> Result<NonNull<c_void>, String> {
        let c_name = CString::new(name).map_err(|_| format!("invalid symbol name: {name}"))?;
        // SAFETY: `self.handle` valid hingga `Drop` dan `c_name` null-terminated.
        let raw = unsafe { dlsym(self.handle.as_ptr(), c_name.as_ptr()) };
        NonNull::new(raw).ok_or_else(|| format!("missing symbol {name}"))
    }
}

impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        // SAFETY: `self.handle` berasal dari `dlopen` dan ditutup tepat sekali saat `Drop`.
        let _ = unsafe { dlclose(self.handle.as_ptr()) };
    }
}

/// pthread_spawn_raw - Membuat thread POSIX baru lewat `pthread_create`.
///
/// # Parameters
/// - `entry`: Fungsi titik masuk `unsafe extern "C" fn(*mut c_void) -> *mut c_void`.
/// - `arg`: Pointer argumen opaque untuk `entry`.
///
/// # Returns
/// `Ok(PthreadT)` berisi ID thread POSIX baru.
///
/// # Errors
/// Mengembalikan kode error `errno` dari `pthread_create`.
///
/// # Safety
/// `arg` wajib valid diakses oleh `entry` sampai `entry` selesai memakainya.
pub unsafe fn pthread_spawn_raw(
    entry: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
) -> Result<PthreadT, c_int> {
    let mut handle: PthreadT = 0;
    // SAFETY: Atribut null memakai default glibc; `entry` dan `arg` dijamin oleh kontrak pemanggil.
    let rc = unsafe { pthread_create(&mut handle, core::ptr::null(), entry, arg) };
    if rc == 0 { Ok(handle) } else { Err(rc) }
}

/// pthread_join_raw - Menunggu thread POSIX selesai lewat `pthread_join`.
///
/// # Parameters
/// - `handle`: ID thread POSIX valid yang belum pernah di-join atau di-detach.
///
/// # Safety
/// Pemanggil menjamin `handle` valid dan tidak dipanggil dari thread `handle` itu sendiri.
pub unsafe fn pthread_join_raw(handle: PthreadT) {
    if handle == 0 {
        return;
    }
    // SAFETY: Kontrak fungsi menjamin `handle` adalah thread joinable valid.
    let _ = unsafe { pthread_join(handle, core::ptr::null_mut()) };
}

/// pthread_exit_now - Mengakhiri thread POSIX aktif melalui `pthread_exit(NULL)`.
pub fn pthread_exit_now() -> ! {
    // SAFETY: `pthread_exit` membersihkan TLS glibc dan membangunkan `pthread_join`.
    unsafe { pthread_exit(core::ptr::null_mut()) }
}

/// pthread_self_raw - Mengembalikan `pthread_t` thread aktif untuk verifikasi TCB glibc.
///
/// # Safety
/// Aman dipanggil pada thread mana pun yang memiliki TCB glibc valid.
#[cfg(test)]
pub unsafe fn pthread_self_raw() -> PthreadT {
    // SAFETY: `pthread_self` selalu aman dipanggil di thread yang diinisialisasi glibc.
    unsafe { pthread_self() }
}
