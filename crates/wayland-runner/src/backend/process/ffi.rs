// Copyright (c) budicuy by dolphin developer 2026
//! Binding glibc minimal (`dlopen`/`dlsym`, `pthread_*`, dan `sigsetjmp`/`siglongjmp`) tanpa crate eksternal.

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

/// SigJmpBuf - Buffer opaque `sigjmp_buf` glibc Linux x86-64 (200 byte, align 8).
#[repr(C, align(8))]
pub struct SigJmpBuf {
    /// Penyimpanan state register `sigsetjmp`.
    pub bytes: [u8; 200],
}

const _: () = assert!(core::mem::size_of::<SigJmpBuf>() == 200);
const _: () = assert!(core::mem::align_of::<SigJmpBuf>() == 8);

impl SigJmpBuf {
    /// zeroed - Membuat buffer `sigjmp_buf` ter-nol.
    pub const fn zeroed() -> Self {
        Self { bytes: [0u8; 200] }
    }
}

/// PthreadAttr - Buffer opaque `pthread_attr_t` glibc Linux x86-64 (56 byte, align 8).
#[repr(C, align(8))]
struct PthreadAttr {
    bytes: [u8; 56],
}

const _: () = assert!(core::mem::size_of::<PthreadAttr>() == 56);
const _: () = assert!(core::mem::align_of::<PthreadAttr>() == 8);

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
    fn pthread_create(
        thread: *mut PthreadT,
        attr: *const PthreadAttr,
        start_routine: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: PthreadT, retval: *mut *mut c_void) -> c_int;
    fn pthread_self() -> PthreadT;
    fn pthread_attr_init(attr: *mut PthreadAttr) -> c_int;
    fn pthread_attr_setstacksize(attr: *mut PthreadAttr, stacksize: usize) -> c_int;
    fn pthread_attr_destroy(attr: *mut PthreadAttr) -> c_int;
    fn pthread_getattr_np(thread: PthreadT, attr: *mut PthreadAttr) -> c_int;
    fn pthread_attr_getstack(
        attr: *const PthreadAttr,
        stackaddr: *mut *mut c_void,
        stacksize: *mut usize,
    ) -> c_int;
    fn __sigsetjmp(env: *mut SigJmpBuf, savemask: c_int) -> c_int;
    fn siglongjmp(env: *mut SigJmpBuf, val: c_int) -> !;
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

    /// symbol_as - Mencari simbol fungsi C dan mengonversinya ke tipe function pointer `F`.
    ///
    /// # Safety
    /// Pemanggil wajib menjamin ABI simbol `name` cocok persis dengan tipe fungsi `F`.
    pub unsafe fn symbol_as<F: Copy>(&self, name: &str) -> Result<F, String> {
        const {
            assert!(core::mem::size_of::<F>() == core::mem::size_of::<*mut c_void>());
        }
        let ptr = self.symbol(name)?.as_ptr();
        // SAFETY: Pemanggil menjamin ABI simbol `name` cocok dengan tipe fungsi `F`, dan
        // `const` assert di atas menjamin `size_of::<F>() == size_of::<*mut c_void>()`.
        Ok(unsafe { core::mem::transmute_copy(&ptr) })
    }
}

impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        // SAFETY: `self.handle` berasal dari `dlopen` dan ditutup tepat sekali saat `Drop`.
        let _ = unsafe { dlclose(self.handle.as_ptr()) };
    }
}

/// pthread_spawn_with_stack - Membuat thread POSIX baru dengan ukuran stack opsional.
///
/// # Parameters
/// - `entry`: Fungsi titik masuk `unsafe extern "C" fn(*mut c_void) -> *mut c_void`.
/// - `arg`: Pointer argumen opaque untuk `entry`.
/// - `stack_size`: Ukuran stack yang diminta dalam byte (`0` memakai default glibc).
///
/// # Returns
/// `Ok(PthreadT)` berisi ID thread POSIX baru.
///
/// # Errors
/// Mengembalikan kode error `errno` dari `pthread_create`.
///
/// # Safety
/// `arg` wajib valid diakses oleh `entry` sampai `entry` selesai memakainya.
pub unsafe fn pthread_spawn_with_stack(
    entry: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
    stack_size: usize,
) -> Result<PthreadT, c_int> {
    let mut handle: PthreadT = 0;
    if stack_size == 0 {
        // SAFETY: Atribut null memakai default glibc; `entry` dan `arg` dijamin oleh pemanggil.
        let rc = unsafe { pthread_create(&mut handle, core::ptr::null(), entry, arg) };
        return if rc == 0 { Ok(handle) } else { Err(rc) };
    }
    let mut attr = PthreadAttr { bytes: [0u8; 56] };
    // SAFETY: `attr` baru dialokasikan di stack dan diinisialisasi glibc.
    if unsafe { pthread_attr_init(&mut attr) } != 0 {
        // SAFETY: Fallback memakai atribut default jika init gagal.
        let rc = unsafe { pthread_create(&mut handle, core::ptr::null(), entry, arg) };
        return if rc == 0 { Ok(handle) } else { Err(rc) };
    }
    let page_aligned = (stack_size.max(64 * 1024).saturating_add(4095)) & !4095;
    // SAFETY: `attr` terinisialisasi valid.
    let _ = unsafe { pthread_attr_setstacksize(&mut attr, page_aligned) };
    // SAFETY: `attr` valid selama `pthread_create` dan dihancurkan tepat sesudahnya.
    let rc = unsafe { pthread_create(&mut handle, &attr, entry, arg) };
    // SAFETY: `attr` sudah selesai dipakai oleh `pthread_create`.
    let _ = unsafe { pthread_attr_destroy(&mut attr) };
    if rc == 0 { Ok(handle) } else { Err(rc) }
}

/// pthread_current_stack_bounds - Membaca `(stack_limit, stack_base)` asli thread POSIX aktif.
///
/// # Returns
/// `Some((limit_bawah, base_atas))` bila `pthread_getattr_np` dan `pthread_attr_getstack` berhasil.
pub fn pthread_current_stack_bounds() -> Option<(u64, u64)> {
    let mut attr = PthreadAttr { bytes: [0u8; 56] };
    let mut stack_addr: *mut c_void = core::ptr::null_mut();
    let mut stack_size: usize = 0;
    // SAFETY: Memanggil `pthread_getattr_np` pada thread aktif dengan buffer `PthreadAttr` valid.
    unsafe {
        let me = pthread_self();
        if pthread_getattr_np(me, &mut attr) != 0 {
            return None;
        }
        let ok = pthread_attr_getstack(&attr, &mut stack_addr, &mut stack_size) == 0;
        let _ = pthread_attr_destroy(&mut attr);
        if !ok || stack_addr.is_null() || stack_size == 0 {
            return None;
        }
    }
    let low = u64::try_from(stack_addr.addr()).ok()?;
    let size = u64::try_from(stack_size).ok()?;
    let raw_high = low.checked_add(size)?;
    // Pada glibc Linux x86-64, `pthread_attr_getstack` mengembalikan rentang termasuk TCB (`struct pthread`)
    // dan blok static TLS (`fs - tls_size .. fs + sizeof(pthread)`) di bagian atas mapping!
    // Jangan pernah mengekspos TCB/TLS glibc ke dalam `TEB.StackBase` (`gs:[0x08]`): batasi <= `rsp` thread.
    let cur_rsp: u64;
    // SAFETY: Membaca register `rsp` thread aktif tanpa efek samping.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) cur_rsp, options(nomem, nostack, preserves_flags));
    }
    let safe_high = if cur_rsp > low && cur_rsp < raw_high {
        cur_rsp & !0xF
    } else {
        raw_high
    };
    Some((low, safe_high))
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

/// siglongjmp_now - Melompat kembali ke `SigJmpBuf` yang dipasang di `posix_thread_entry`.
///
/// # Safety
/// `env` wajib menunjuk `SigJmpBuf` aktif milik frame pemanggil di atas stack thread yang sama
/// dan tidak boleh ada `Drop` guard aktif di antara titik lompat dan target.
pub unsafe fn siglongjmp_now(env: *mut SigJmpBuf) -> ! {
    // SAFETY: Kontrak fungsi menjamin `env` valid dan bebas live `Drop` guard.
    unsafe { siglongjmp(env, 1) }
}

/// run_with_exit_jmp - Menjalankan `entry_fn(arg)` dengan titik kembali `__sigsetjmp` di luar IR Rust.
///
/// # Safety
/// `jmp_buf` wajib menunjuk buffer 200-byte valid selama panggilan berlangsung.
#[unsafe(naked)]
pub unsafe extern "C" fn run_with_exit_jmp(
    entry_fn: unsafe extern "C" fn(*mut c_void) -> u32,
    arg: *mut c_void,
    jmp_buf: *mut SigJmpBuf,
) -> u32 {
    core::arch::naked_asm!(
        "push rbx",
        "push r12",
        "push r13",
        "mov rbx, rdi",
        "mov r12, rsi",
        "mov r13, rdx",
        "mov rdi, rdx",
        "xor esi, esi",
        "call {sigsetjmp}",
        "test eax, eax",
        "jnz 2f",
        "mov rdi, r12",
        "call rbx",
        "jmp 3f",
        "2:",
        "xor eax, eax",
        "3:",
        "pop r13",
        "pop r12",
        "pop rbx",
        "ret",
        sigsetjmp = sym __sigsetjmp,
    );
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

#[cfg(test)]
mod tests {
    use super::DynamicLibrary;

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
        // SAFETY: Nama mengandung byte NUL ditolak oleh `CString::new` sebelum `dlsym`.
        assert!(unsafe { lib.symbol_as::<unsafe extern "C" fn()>("bad\0name") }.is_err());
    }
}
