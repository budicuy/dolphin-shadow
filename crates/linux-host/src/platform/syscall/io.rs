// Copyright (c) budicuy by dolphin developer 2026
//! Syscall I/O berkas, direktori, descriptor, ioctl, fcntl, dan poll.

use super::*;

/// sys_read - Membaca byte dari `fd` ke dalam `buf`.
///
/// # Parameters
/// - `fd`: File descriptor sumber.
/// - `buf`: Buffer tujuan.
///
/// # Returns
/// Jumlah byte yang terbaca.
///
/// # Errors
/// Mengembalikan `Errno` jika kernel menolak pembacaan.
///
/// # Context
/// Syscall Linux x86-64 `read` (`SYS_READ`).
pub fn sys_read(fd: FileDescriptor, buf: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: `buf.as_mut_ptr()` valid dan writable sepanjang `buf.len()` byte.
    let raw = unsafe {
        syscall3(
            SYS_READ,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            buf.as_mut_ptr().addr(),
            buf.len(),
        )
    };
    decode_result(raw)
}

/// sys_write - Menulis byte dari `buf` ke dalam `fd`.
///
/// # Parameters
/// - `fd`: File descriptor tujuan.
/// - `buf`: Slice byte yang akan ditulis.
///
/// # Returns
/// Jumlah byte yang berhasil ditulis.
///
/// # Errors
/// Mengembalikan `Errno` jika kernel menolak penulisan.
///
/// # Context
/// Syscall Linux x86-64 `write` (`SYS_WRITE`).
pub fn sys_write(fd: FileDescriptor, buf: &[u8]) -> Result<usize, Errno> {
    // SAFETY: `buf.as_ptr()` valid dan readable sepanjang `buf.len()` byte.
    let raw = unsafe {
        syscall3(
            SYS_WRITE,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            buf.as_ptr().addr(),
            buf.len(),
        )
    };
    decode_result(raw)
}

/// sys_pread64 - Membaca byte dari `fd` pada `offset` tanpa mengubah posisi cursor berkas.
///
/// # Parameters
/// - `fd`: File descriptor sumber.
/// - `buf`: Buffer tujuan writable.
/// - `offset`: Offset absolut non-negatif dalam byte.
///
/// # Returns
/// Jumlah byte yang berhasil dibaca.
///
/// # Errors
/// Mengembalikan `Errno` bila syscall gagal.
///
/// # Context
/// Syscall Linux x86-64 `pread64` (`SYS_PREAD64 = 17`).
pub fn sys_pread64(fd: FileDescriptor, buf: &mut [u8], offset: i64) -> Result<usize, Errno> {
    // SAFETY: `buf.as_mut_ptr()` valid dan writable sepanjang `buf.len()` byte.
    let raw = unsafe {
        syscall4(
            SYS_PREAD64,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            buf.as_mut_ptr().addr(),
            buf.len(),
            usize::from_ne_bytes(offset.to_ne_bytes()),
        )
    };
    decode_result(raw)
}

/// sys_pwrite64 - Menulis byte ke `fd` pada `offset` tanpa mengubah posisi cursor berkas.
///
/// # Parameters
/// - `fd`: File descriptor tujuan.
/// - `buf`: Data sumber yang akan ditulis.
/// - `offset`: Offset absolut non-negatif dalam byte.
///
/// # Returns
/// Jumlah byte yang berhasil ditulis.
///
/// # Errors
/// Mengembalikan `Errno` bila syscall gagal.
///
/// # Context
/// Syscall Linux x86-64 `pwrite64` (`SYS_PWRITE64 = 18`).
pub fn sys_pwrite64(fd: FileDescriptor, buf: &[u8], offset: i64) -> Result<usize, Errno> {
    // SAFETY: `buf.as_ptr()` valid dan readable sepanjang `buf.len()` byte.
    let raw = unsafe {
        syscall4(
            SYS_PWRITE64,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            buf.as_ptr().addr(),
            buf.len(),
            usize::from_ne_bytes(offset.to_ne_bytes()),
        )
    };
    decode_result(raw)
}

/// sys_openat - Membuka berkas atau perangkat berdasarkan path null-terminated.
///
/// # Parameters
/// - `dirfd`: Direktori basis (`FileDescriptor::AT_FDCWD` untuk path relatif cwd/absolut).
/// - `path_nul`: Slice path yang wajib berakhir dengan byte `\0`.
/// - `flags`: Bitmask `O_*`.
/// - `mode`: Permission bit ketika `O_CREAT` digunakan.
///
/// # Returns
/// `FileDescriptor` yang baru dibuka.
///
/// # Errors
/// Mengembalikan `Errno::EINVAL` bila `path_nul` tidak diakhiri `\0`, atau `Errno` kernel.
///
/// # Context
/// Syscall Linux x86-64 `openat` (`SYS_OPENAT`).
pub fn sys_openat(
    dirfd: FileDescriptor,
    path_nul: &[u8],
    flags: i32,
    mode: u32,
) -> Result<FileDescriptor, Errno> {
    if path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: `path_nul` dijamin tidak kosong dan diakhiri byte null.
    let raw = unsafe {
        syscall4(
            SYS_OPENAT,
            usize::from_ne_bytes(i64::from(dirfd.as_raw()).to_ne_bytes()),
            path_nul.as_ptr().addr(),
            usize::from_ne_bytes(i64::from(flags).to_ne_bytes()),
            usize::try_from(mode).unwrap_or(0),
        )
    };
    let fd_usize = decode_result(raw)?;
    let fd_i32 = i32::try_from(fd_usize).map_err(|_| Errno::EINVAL)?;
    Ok(FileDescriptor::from_raw(fd_i32))
}

/// sys_close - Menutup file descriptor kernel.
///
/// # Parameters
/// - `fd`: File descriptor yang akan ditutup.
///
/// # Returns
/// `Ok(())` jika penutupan berhasil.
///
/// # Errors
/// Mengembalikan `Errno` jika fd tidak valid atau gagal ditutup.
///
/// # Context
/// Syscall Linux x86-64 `close` (`SYS_CLOSE`).
pub fn sys_close(fd: FileDescriptor) -> Result<(), Errno> {
    // SAFETY: `close` hanya menerima integer file descriptor.
    let raw = unsafe {
        syscall1(
            SYS_CLOSE,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_fstat_size - Membaca ukuran byte berkas terbuka melalui `fstat`.
///
/// # Parameters
/// - `fd`: File descriptor berkas reguler.
///
/// # Returns
/// Ukuran berkas dalam `u64`.
///
/// # Errors
/// Mengembalikan `Errno` bila syscall gagal atau ukuran negatif.
///
/// # Context
/// Syscall Linux x86-64 `fstat` (`SYS_FSTAT`) memakai struct `LinuxStat` 144 byte.
pub fn sys_fstat_size(fd: FileDescriptor) -> Result<u64, Errno> {
    let mut stat = LinuxStat {
        st_dev: 0,
        st_ino: 0,
        st_nlink: 0,
        st_mode: 0,
        st_uid: 0,
        st_gid: 0,
        padding0: 0,
        st_rdev: 0,
        st_size: 0,
        reserved_tail: [0; 11],
    };
    // SAFETY: `stat` terinisialisasi penuh dan berukuran tepat 144 byte sesuai ABI x86-64.
    let raw = unsafe {
        syscall2(
            SYS_FSTAT,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            core::ptr::from_mut(&mut stat).addr(),
        )
    };
    decode_result(raw)?;
    u64::try_from(stat.st_size).map_err(|_| Errno::EINVAL)
}

/// sys_fstat_info - Mengambil metadata lengkap `StatLayout` (144 byte) dari file descriptor aktif.
///
/// # Parameters
/// - `fd`: File descriptor Linux yang valid.
///
/// # Returns
/// `StatLayout` berisi ukuran, mode, dan timestamp berkas.
pub fn sys_fstat_info(fd: FileDescriptor) -> Result<StatLayout, Errno> {
    let mut stat = StatLayout::default();
    // SAFETY: `stat` berukuran tepat 144 byte sesuai ABI `struct stat` Linux x86-64.
    let raw = unsafe {
        syscall2(
            SYS_FSTAT,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            core::ptr::from_mut(&mut stat).addr(),
        )
    };
    decode_result(raw)?;
    Ok(stat)
}

/// sys_ioctl - Mengirim permintaan `ioctl` ke perangkat kernel (mis. `/dev/ntsync`).
///
/// # Parameters
/// - `fd`: File descriptor perangkat atau objek NTSync.
/// - `request`: Kode request `ioctl` 64-bit.
/// - `arg`: Pointer struct argumen sesuai spesifikasi kernel.
///
/// # Returns
/// Nilai kembalian positif/nol dari kernel sebagai `u64`.
///
/// # Errors
/// Mengembalikan `Errno` bila `ioctl` gagal.
///
/// # Context
/// Syscall Linux x86-64 `ioctl` (`SYS_IOCTL`).
pub fn sys_ioctl(fd: FileDescriptor, request: u64, arg: *mut u8) -> Result<u64, Errno> {
    let req = usize::try_from(request).map_err(|_| Errno::EINVAL)?;
    // SAFETY: Pemanggil menjamin `arg` valid sesuai kontrak `request` kernel.
    let raw = unsafe {
        syscall3(
            SYS_IOCTL,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            req,
            arg.addr(),
        )
    };
    let ok = decode_result(raw)?;
    u64::try_from(ok).map_err(|_| Errno::EINVAL)
}

/// sys_lseek - Menggeser offset baca/tulis berkas terbuka.
///
/// # Parameters
/// - `fd`: File descriptor berkas reguler.
/// - `offset`: Pergeseran byte bertanda.
/// - `whence`: Titik acuan (`SEEK_SET`, `SEEK_CUR`, `SEEK_END`).
///
/// # Returns
/// Posisi byte baru dari awal berkas sebagai `u64`.
///
/// # Errors
/// Mengembalikan `Errno` jika `fd` bukan seekable atau offset invalid.
///
/// # Context
/// Syscall Linux x86-64 `lseek` (`SYS_LSEEK`).
pub fn sys_lseek(fd: FileDescriptor, offset: i64, whence: i32) -> Result<u64, Errno> {
    // SAFETY: `lseek` hanya mengoper nilai skalar ke kernel.
    let raw = unsafe {
        syscall3(
            SYS_LSEEK,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            usize::from_ne_bytes(offset.to_ne_bytes()),
            usize::from_ne_bytes(i64::from(whence).to_ne_bytes()),
        )
    };
    let pos = decode_result(raw)?;
    u64::try_from(pos).map_err(|_| Errno::EINVAL)
}

/// sys_ftruncate - Memangkas atau memperluas ukuran berkas terbuka.
///
/// # Parameters
/// - `fd`: File descriptor berkas writable.
/// - `length`: Ukuran target dalam byte (`>= 0`).
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak pemangkasan.
///
/// # Context
/// Syscall Linux x86-64 `ftruncate` (`SYS_FTRUNCATE`).
pub fn sys_ftruncate(fd: FileDescriptor, length: i64) -> Result<(), Errno> {
    // SAFETY: `ftruncate` hanya mengoper skalar ke kernel.
    let raw = unsafe {
        syscall2(
            SYS_FTRUNCATE,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            usize::from_ne_bytes(length.to_ne_bytes()),
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_fsync - Memaksa penulisan buffer berkas ke penyimpanan.
///
/// # Parameters
/// - `fd`: File descriptor berkas terbuka.
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` bila `fsync` gagal.
///
/// # Context
/// Syscall Linux x86-64 `fsync` (`SYS_FSYNC`).
pub fn sys_fsync(fd: FileDescriptor) -> Result<(), Errno> {
    // SAFETY: `fsync` hanya mengoper integer file descriptor.
    let raw = unsafe {
        syscall1(
            SYS_FSYNC,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_mkdirat - Membuat direktori baru berdasarkan path null-terminated.
///
/// # Parameters
/// - `dirfd`: Direktori basis (`FileDescriptor::AT_FDCWD`).
/// - `path_nul`: Path direktori diakhiri `\0`.
/// - `mode`: Permission bit POSIX (mis. `0o755`).
///
/// # Returns
/// `Ok(())` bila berhasil dibuat.
///
/// # Errors
/// Mengembalikan `Errno::EINVAL` bila tidak null-terminated atau `Errno` kernel.
///
/// # Context
/// Syscall Linux x86-64 `mkdirat` (`SYS_MKDIRAT`).
pub fn sys_mkdirat(dirfd: FileDescriptor, path_nul: &[u8], mode: u32) -> Result<(), Errno> {
    if path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: `path_nul` dijamin non-kosong dan berakhir `\0`.
    let raw = unsafe {
        syscall3(
            SYS_MKDIRAT,
            usize::from_ne_bytes(i64::from(dirfd.as_raw()).to_ne_bytes()),
            path_nul.as_ptr().addr(),
            usize::try_from(mode).unwrap_or(0),
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_getdents64 - Membaca entri direktori mentah `linux_dirent64` ke dalam `buf`.
///
/// # Parameters
/// - `fd`: File descriptor direktori terbuka (`O_DIRECTORY`).
/// - `buf`: Buffer tujuan byte mentah.
///
/// # Returns
/// Jumlah byte yang ditulis kernel (`0` berarti akhir direktori).
///
/// # Errors
/// Mengembalikan `Errno` bila `fd` bukan direktori atau pembacaan gagal.
///
/// # Context
/// Syscall Linux x86-64 `getdents64` (`SYS_GETDENTS64`).
pub fn sys_getdents64(fd: FileDescriptor, buf: &mut [u8]) -> Result<usize, Errno> {
    // SAFETY: `buf` valid dan writable sepanjang `buf.len()` byte.
    let raw = unsafe {
        syscall3(
            SYS_GETDENTS64,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
            buf.as_mut_ptr().addr(),
            buf.len(),
        )
    };
    decode_result(raw)
}

/// sys_dup - Menduplikasi file descriptor menjadi descriptor independen baru.
///
/// # Parameters
/// - `fd`: File descriptor sumber.
///
/// # Returns
/// `FileDescriptor` baru yang menunjuk objek kernel sama dengan masa hidup independen.
///
/// # Errors
/// Mengembalikan `Errno` jika `fd` tidak valid atau batas fd proses tercapai.
///
/// # Context
/// Syscall Linux x86-64 `dup` (`SYS_DUP`).
pub fn sys_dup(fd: FileDescriptor) -> Result<FileDescriptor, Errno> {
    // SAFETY: `dup` hanya menerima integer file descriptor.
    let raw = unsafe {
        syscall1(
            SYS_DUP,
            usize::from_ne_bytes(i64::from(fd.as_raw()).to_ne_bytes()),
        )
    };
    let fd_usize = decode_result(raw)?;
    let fd_i32 = i32::try_from(fd_usize).map_err(|_| Errno::EINVAL)?;
    Ok(FileDescriptor::from_raw(fd_i32))
}

/// sys_unlinkat - Menghapus berkas relatif terhadap `dir_fd`.
///
/// # Parameters
/// - `dir_fd`: Descriptor direktori dasar (`AT_FDCWD` untuk path relatif proses).
/// - `path_nul`: Path null-terminated UTF-8.
/// - `flags`: Flag `unlinkat` (`0` untuk berkas, `AT_REMOVEDIR` untuk direktori).
///
/// # Returns
/// `Ok(())` bila berkas berhasil dihapus.
///
/// # Errors
/// Mengembalikan `Errno` bila berkas tidak ditemukan atau izin ditolak.
///
/// # Context
/// Dipakai oleh `DeleteFileW` di `win32/kernel32/`.
pub fn sys_unlinkat(dir_fd: FileDescriptor, path_nul: &[u8], flags: i32) -> Result<(), Errno> {
    if !path_nul.ends_with(&[0]) {
        return Err(Errno::EINVAL);
    }
    let dir_usize = usize::from_ne_bytes(i64::from(dir_fd.as_raw()).to_ne_bytes());
    let flags_usize = usize::from_ne_bytes(i64::from(flags).to_ne_bytes());
    // SAFETY: `path_nul` dijamin berakhir nol dan valid selama syscall.
    let raw = unsafe { syscall3(SYS_UNLINKAT, dir_usize, path_nul.as_ptr().addr(), flags_usize) };
    decode_result(raw).map(|_| ())
}

/// sys_lstat - Membaca metadata berkas atau symlink tanpa mengikuti symlink target.
///
/// # Parameters
/// - `path_nul`: Path Linux null-terminated.
///
/// # Returns
/// `StatLayout` berisi mode, ukuran, dan timestamp.
///
/// # Errors
/// Mengembalikan `Errno` jika path tidak valid atau tidak ditemukan.
pub fn sys_lstat(path_nul: &[u8]) -> Result<StatLayout, Errno> {
    if path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    let mut stat = StatLayout::default();
    // SAFETY: `path_nul` berakhiran null dan `stat` writable 144 byte.
    let ret = unsafe {
        syscall2(
            SYS_LSTAT,
            path_nul.as_ptr().addr(),
            core::ptr::from_mut(&mut stat).addr(),
        )
    };
    decode_result(ret).map(|_| stat)
}

/// sys_symlinkat - Membuat symlink baru `link_path_nul` yang menunjuk `target_nul`.
pub fn sys_symlinkat(
    target_nul: &[u8],
    new_dir_fd: FileDescriptor,
    link_path_nul: &[u8],
) -> Result<(), Errno> {
    if target_nul.last() != Some(&0) || link_path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: Kedua slice path berakhiran byte null yang valid.
    let ret = unsafe {
        syscall3(
            SYS_SYMLINKAT,
            target_nul.as_ptr().addr(),
            usize::from_ne_bytes(i64::from(new_dir_fd.as_raw()).to_ne_bytes()),
            link_path_nul.as_ptr().addr(),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_readlinkat - Membaca isi target dari sebuah symlink.
pub fn sys_readlinkat(
    dir_fd: FileDescriptor,
    path_nul: &[u8],
    buf: &mut [u8],
) -> Result<usize, Errno> {
    if path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: `path_nul` null-terminated dan `buf` writable sepanjang `buf.len()`.
    let ret = unsafe {
        syscall4(
            SYS_READLINKAT,
            usize::from_ne_bytes(i64::from(dir_fd.as_raw()).to_ne_bytes()),
            path_nul.as_ptr().addr(),
            buf.as_mut_ptr().addr(),
            buf.len(),
        )
    };
    decode_result(ret)
}

/// sys_renameat - Mengganti nama atau memindahkan berkas secara atomik.
pub fn sys_renameat(
    old_dir_fd: FileDescriptor,
    old_path_nul: &[u8],
    new_dir_fd: FileDescriptor,
    new_path_nul: &[u8],
) -> Result<(), Errno> {
    if old_path_nul.last() != Some(&0) || new_path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: Kedua slice path null-terminated.
    let ret = unsafe {
        syscall4(
            SYS_RENAMEAT,
            usize::from_ne_bytes(i64::from(old_dir_fd.as_raw()).to_ne_bytes()),
            old_path_nul.as_ptr().addr(),
            usize::from_ne_bytes(i64::from(new_dir_fd.as_raw()).to_ne_bytes()),
            new_path_nul.as_ptr().addr(),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_pipe2 - Membuat pasangan pipe `(read_fd, write_fd)` Linux.
pub fn sys_pipe2(flags: i32) -> Result<(FileDescriptor, FileDescriptor), Errno> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` writable 8 byte sesuai ABI `pipe2`.
    let ret = unsafe {
        syscall2(
            SYS_PIPE2,
            fds.as_mut_ptr().addr(),
            usize::from_ne_bytes(i64::from(flags).to_ne_bytes()),
        )
    };
    decode_result(ret)?;
    Ok((FileDescriptor::from_raw(fds[0]), FileDescriptor::from_raw(fds[1])))
}

/// sys_dup2 - Menduplikasi `old_fd` ke nomor descriptor tetap `new_fd`.
pub fn sys_dup2(old_fd: FileDescriptor, new_fd: FileDescriptor) -> Result<FileDescriptor, Errno> {
    // SAFETY: Syscall `dup2` hanya memanipulasi tabel fd proses aktif.
    let ret = unsafe {
        syscall2(
            SYS_DUP2,
            usize::from_ne_bytes(i64::from(old_fd.as_raw()).to_ne_bytes()),
            usize::from_ne_bytes(i64::from(new_fd.as_raw()).to_ne_bytes()),
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw)
        .map(FileDescriptor::from_raw)
        .map_err(|_| Errno::EOVERFLOW)
}

/// sys_poll - Menunggu kesiapan I/O pada daftar `PollFdLayout`.
pub fn sys_poll(fds: &mut [PollFdLayout], timeout_ms: i32) -> Result<usize, Errno> {
    let ptr_addr = if fds.is_empty() {
        0
    } else {
        fds.as_mut_ptr().addr()
    };
    // SAFETY: `fds` mutable valid sepanjang `fds.len()` elemen `PollFdLayout`.
    let ret = unsafe {
        syscall3(
            SYS_POLL,
            ptr_addr,
            fds.len(),
            i32_as_syscall_arg(timeout_ms),
        )
    };
    decode_result(ret)
}

/// sys_ioctl_fionread - Membaca jumlah byte siap dibaca pada socket/pipe (`FIONREAD`).
///
/// # Parameters
/// - `fd`: File descriptor socket/pipe aktif.
///
/// # Returns
/// `Ok(bytes_available)` atau `Err(Errno)` bila kernel menolak `ioctl`.
pub fn sys_ioctl_fionread(fd: FileDescriptor) -> Result<u32, Errno> {
    let mut avail: i32 = 0;
    // SAFETY: `avail` writable 4 byte sesuai kontrak ABI Linux `FIONREAD`.
    let ret = unsafe {
        syscall3(
            SYS_IOCTL,
            i32_as_syscall_arg(fd.as_raw()),
            FIONREAD,
            core::ptr::from_mut(&mut avail).addr(),
        )
    };
    decode_result(ret)?;
    if avail <= 0 {
        Ok(0)
    } else {
        u32::try_from(avail).map_err(|_| Errno::EOVERFLOW)
    }
}

/// sys_fcntl - Menjalankan perintah `fcntl(fd, cmd, arg)` pada file descriptor Linux.
pub fn sys_fcntl(fd: FileDescriptor, cmd: i32, arg: i32) -> Result<i32, Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `fcntl(fd, cmd, arg)`.
    let ret = unsafe {
        syscall3(
            SYS_FCNTL,
            i32_as_syscall_arg(fd.as_raw()),
            i32_as_syscall_arg(cmd),
            i32_as_syscall_arg(arg),
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw).map_err(|_| Errno::EOVERFLOW)
}

