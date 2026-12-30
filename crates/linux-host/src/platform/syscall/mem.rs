// Copyright (c) budicuy by dolphin developer 2026
//! Syscall pemetaan memori virtual (`mmap`/`mprotect`/`madvise`/`munmap`), `memfd_create`, dan `getrandom`.

use super::*;

/// sys_mmap - Memetakan region memori virtual anonim atau berbasis berkas.
///
/// # Parameters
/// - `hint`: Alamat virtual preferensi opsional.
/// - `len`: Ukuran pemetaan non-nol dalam byte.
/// - `prot`: Bitmask `PROT_*`.
/// - `flags`: Bitmask `MAP_*`.
/// - `fd`: File descriptor opsional (`None` diterjemahkan ke `-1`).
/// - `offset`: Offset berkas dalam byte.
///
/// # Returns
/// `NonNull<u8>` menunjuk awal pemetaan baru.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak pemetaan.
///
/// # Context
/// Syscall Linux x86-64 `mmap` (`SYS_MMAP`).
pub fn sys_mmap(
    hint: Option<VirtualAddress>,
    len: NonZeroUsize,
    prot: i32,
    flags: i32,
    fd: Option<FileDescriptor>,
    offset: i64,
) -> Result<NonNull<u8>, Errno> {
    let hint_arg = match hint {
        Some(address) => usize::try_from(address.as_u64()).map_err(|_| Errno::EINVAL)?,
        None => 0,
    };
    let fd_raw = match fd {
        Some(descriptor) => descriptor.as_raw(),
        None => -1,
    };
    // SAFETY: Argumen `mmap` divalidasi oleh kernel; pointer hasil dicek non-null & bebas errno.
    let raw = unsafe {
        syscall6(
            SYS_MMAP,
            hint_arg,
            len.get(),
            usize::from_ne_bytes(i64::from(prot).to_ne_bytes()),
            usize::from_ne_bytes(i64::from(flags).to_ne_bytes()),
            usize::from_ne_bytes(i64::from(fd_raw).to_ne_bytes()),
            usize::from_ne_bytes(offset.to_ne_bytes()),
        )
    };
    let addr = decode_result(raw)?;
    let ptr = core::ptr::with_exposed_provenance_mut::<u8>(addr);
    NonNull::new(ptr).ok_or(Errno::EINVAL)
}

/// sys_mprotect - Mengubah proteksi memori (`PROT_*`) untuk rentang terpetakan.
///
/// # Parameters
/// - `addr`: Pointer basis region yang selaras halaman.
/// - `len`: Ukuran region non-nol.
/// - `prot`: Bitmask `PROT_*` baru.
///
/// # Returns
/// `Ok(())` bila proteksi berhasil diubah.
///
/// # Errors
/// Mengembalikan `Errno` jika alignment/alamat tidak valid.
///
/// # Context
/// Syscall Linux x86-64 `mprotect` (`SYS_MPROTECT`).
pub fn sys_mprotect(addr: NonNull<u8>, len: NonZeroUsize, prot: i32) -> Result<(), Errno> {
    // SAFETY: Pemanggil menjamin rentang `(addr, len)` berasal dari pemetaan valid.
    let raw = unsafe {
        syscall3(
            SYS_MPROTECT,
            addr.as_ptr().addr(),
            len.get(),
            usize::from_ne_bytes(i64::from(prot).to_ne_bytes()),
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_madvise - Memberi petunjuk pengelolaan halaman memori virtual ke kernel Linux.
///
/// # Parameters
/// - `addr`: Pointer basis region yang selaras halaman.
/// - `len`: Ukuran region non-nol.
/// - `advice`: Konstanta `MADV_*` (mis. `MADV_DONTNEED`).
///
/// # Returns
/// `Ok(())` bila petunjuk diterima kernel.
///
/// # Errors
/// Mengembalikan `Errno` jika rentang alamat atau konstanta `advice` tidak valid.
///
/// # Context
/// Syscall Linux x86-64 `madvise` (`SYS_MADVISE`).
pub fn sys_madvise(addr: NonNull<u8>, len: NonZeroUsize, advice: i32) -> Result<(), Errno> {
    // SAFETY: Pemanggil menjamin rentang `(addr, len)` berasal dari pemetaan valid.
    let raw = unsafe {
        syscall3(
            SYS_MADVISE,
            addr.as_ptr().addr(),
            len.get(),
            usize::from_ne_bytes(i64::from(advice).to_ne_bytes()),
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_munmap - Melepaskan region memori virtual terpetakan.
///
/// # Parameters
/// - `addr`: Pointer basis region yang akan dilepas.
/// - `len`: Ukuran region non-nol.
///
/// # Returns
/// `Ok(())` bila pelepasan berhasil.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel gagal melepas pemetaan.
///
/// # Context
/// Syscall Linux x86-64 `munmap` (`SYS_MUNMAP`).
pub fn sys_munmap(addr: NonNull<u8>, len: NonZeroUsize) -> Result<(), Errno> {
    // SAFETY: Pemanggil menjamin tidak ada lagi referensi hidup ke `(addr, len)`.
    let raw = unsafe { syscall2(SYS_MUNMAP, addr.as_ptr().addr(), len.get()) };
    decode_result(raw).map(|_| ())
}

/// sys_getrandom - Mengisi `buf` dengan byte acak kriptografis dari kernel Linux.
pub fn sys_getrandom(buf: &mut [u8], flags: u32) -> Result<usize, Errno> {
    // SAFETY: `buf` writable sepanjang `buf.len()`.
    let ret = unsafe { syscall3(SYS_GETRANDOM, buf.as_mut_ptr().addr(), buf.len(), usize::try_from(flags).unwrap_or(0)) };
    decode_result(ret)
}

#[repr(C)]
struct IoVec {
    iov_base: usize,
    iov_len: usize,
}

const SYS_PROCESS_VM_READV: usize = 310;
const SYS_PROCESS_VM_WRITEV: usize = 311;

/// sys_process_vm_readv_self - Membaca rentang memori proses sendiri secara aman (mengembalikan `EFAULT` bila tak terpetakan).
pub fn sys_process_vm_readv_self(src_addr: usize, dst: &mut [u8]) -> Result<usize, Errno> {
    let pid = usize::try_from(super::sys_getpid()).unwrap_or(0);
    let local = IoVec {
        iov_base: dst.as_mut_ptr().addr(),
        iov_len: dst.len(),
    };
    let remote = IoVec {
        iov_base: src_addr,
        iov_len: dst.len(),
    };
    // SAFETY: `local` dan `remote` valid di stack; kernel memvalidasi `src_addr` tanpa `SIGSEGV`.
    let raw = unsafe {
        let ret: isize;
        core::arch::asm!(
            "syscall",
            in("rax") SYS_PROCESS_VM_READV,
            in("rdi") pid,
            in("rsi") core::ptr::from_ref(&local),
            in("rdx") 1usize,
            in("r10") core::ptr::from_ref(&remote),
            in("r8") 1usize,
            in("r9") 0usize,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
        ret
    };
    decode_result(raw)
}

/// sys_process_vm_writev_self - Menulis rentang memori proses sendiri secara aman (mengembalikan `EFAULT` bila read-only/tak terpetakan).
pub fn sys_process_vm_writev_self(dst_addr: usize, src: &[u8]) -> Result<usize, Errno> {
    let pid = usize::try_from(super::sys_getpid()).unwrap_or(0);
    let local = IoVec {
        iov_base: src.as_ptr().addr(),
        iov_len: src.len(),
    };
    let remote = IoVec {
        iov_base: dst_addr,
        iov_len: src.len(),
    };
    // SAFETY: `local` dan `remote` valid di stack; kernel memvalidasi `dst_addr` tanpa `SIGSEGV`.
    let raw = unsafe {
        let ret: isize;
        core::arch::asm!(
            "syscall",
            in("rax") SYS_PROCESS_VM_WRITEV,
            in("rdi") pid,
            in("rsi") core::ptr::from_ref(&local),
            in("rdx") 1usize,
            in("r10") core::ptr::from_ref(&remote),
            in("r8") 1usize,
            in("r9") 0usize,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
        ret
    };
    decode_result(raw)
}

/// sys_memfd_create - Membuat berkas memori anonim Linux (`memfd_create`).
///
/// # Parameters
/// - `name_nul`: Nama pendek berakhiran NUL untuk identifikasi di `/proc`.
/// - `flags`: Kombinasi `MFD_*` seperti `MFD_CLOEXEC`.
///
/// # Returns
/// `Ok(FileDescriptor)` untuk berkas memori anonim yang dapat di-`ftruncate` dan `MAP_SHARED`.
///
/// # Errors
/// Mengembalikan `Errno::EINVAL` bila `name_nul` tidak berakhiran NUL, atau kode error kernel.
///
/// # Context
/// Dipakai untuk `CreateFileMappingA/W` anonim agar bisa dibagikan lintas proses via `SCM_RIGHTS`.
pub fn sys_memfd_create(name_nul: &[u8], flags: u32) -> Result<FileDescriptor, Errno> {
    if name_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: `name_nul` sudah diverifikasi berakhiran NUL dan valid sepanjang slice.
    let ret = unsafe {
        syscall2(
            SYS_MEMFD_CREATE,
            name_nul.as_ptr().addr(),
            usize::try_from(flags).unwrap_or(0),
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw)
        .map(FileDescriptor::from_raw)
        .map_err(|_| Errno::EOVERFLOW)
}

