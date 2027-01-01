// Copyright (c) budicuy by dolphin developer 2026
//! Pembungkus raw syscall Linux x86-64 bebas `libc` dengan newtype domain.

mod io;
mod mem;
mod net;
mod proc;
mod sync;
#[cfg(test)]
mod tests;

pub use io::*;
pub use mem::*;
pub use net::*;
pub use proc::*;
pub use sync::*;

use core::arch::asm;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::AtomicU32;
use portable_executable::VirtualAddress;

/// FileDescriptor - Newtype `#[repr(transparent)]` untuk file descriptor Linux.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileDescriptor(i32);

const _: () = assert!(core::mem::size_of::<FileDescriptor>() == 4);

impl FileDescriptor {
    /// File descriptor input standar (`0`).
    pub const STANDARD_INPUT: Self = Self(0);
    /// File descriptor output standar (`1`).
    pub const STANDARD_OUTPUT: Self = Self(1);
    /// File descriptor error standar (`2`).
    pub const STANDARD_ERROR: Self = Self(2);
    /// Sentinel direktori kerja aktif untuk `openat` (`-100`).
    pub const AT_FDCWD: Self = Self(-100);

    /// from_raw - Membungkus nilai `i32` menjadi `FileDescriptor`.
    ///
    /// # Parameters
    /// - `raw`: Nilai file descriptor mentah dari kernel.
    ///
    /// # Returns
    /// Instance `FileDescriptor`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// as_raw - Mengembalikan nilai integer file descriptor mentah.
    ///
    /// # Returns
    /// Nilai `i32` internal.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn as_raw(self) -> i32 {
        self.0
    }
}

/// Errno - Newtype `#[repr(transparent)]` untuk kode error positif Linux (`-ret`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Errno(pub i32);

const _: () = assert!(core::mem::size_of::<Errno>() == 4);

impl Errno {
    /// Operasi tidak diizinkan (`EPERM`).
    pub const EPERM: Self = Self(1);
    /// Berkas atau perangkat tidak ditemukan (`ENOENT`).
    pub const ENOENT: Self = Self(2);
    /// Proses tidak ditemukan (`ESRCH`).
    pub const ESRCH: Self = Self(3);
    /// Syscall terinterupsi oleh sinyal (`EINTR`).
    pub const EINTR: Self = Self(4);
    /// Nilai tidak cocok atau resource sibuk sementara (`EAGAIN`).
    pub const EAGAIN: Self = Self(11);
    /// Izin ditolak (`EACCES`).
    pub const EACCES: Self = Self(13);
    /// Direktori/berkas sudah ada (`EEXIST`).
    pub const EEXIST: Self = Self(17);
    /// Argumen tidak valid (`EINVAL`).
    pub const EINVAL: Self = Self(22);
    /// Nilai hasil meluap (`EOVERFLOW`).
    pub const EOVERFLOW: Self = Self(75);
    /// Alamat lokal sudah digunakan (`EADDRINUSE`).
    pub const EADDRINUSE: Self = Self(98);
    /// Broken pipe (`EPIPE`).
    pub const EPIPE: Self = Self(32);
    /// Socket type tidak cocok untuk protokol (`EPROTOTYPE`).
    pub const EPROTOTYPE: Self = Self(91);
    /// Koneksi di-reset oleh peer (`ECONNRESET`).
    pub const ECONNRESET: Self = Self(104);
    /// Socket tidak terhubung (`ENOTCONN`).
    pub const ENOTCONN: Self = Self(107);
    /// Operasi tunggu kehabisan waktu (`ETIMEDOUT`).
    pub const ETIMEDOUT: Self = Self(110);
    /// Koneksi ditolak oleh peer (`ECONNREFUSED`).
    pub const ECONNREFUSED: Self = Self(111);
}

/// Proteksi halaman: tanpa akses (`PROT_NONE`).
pub const PROT_NONE: i32 = 0x0;
/// Proteksi halaman: baca (`PROT_READ`).
pub const PROT_READ: i32 = 0x1;
/// Proteksi halaman: tulis (`PROT_WRITE`).
pub const PROT_WRITE: i32 = 0x2;
/// Proteksi halaman: eksekusi (`PROT_EXEC`).
pub const PROT_EXEC: i32 = 0x4;

/// Flag `mmap`: pemetaan berbagi lintas proses/compositor (`MAP_SHARED`).
pub const MAP_SHARED: i32 = 0x01;
/// Flag `mmap`: pemetaan privat copy-on-write (`MAP_PRIVATE`).
pub const MAP_PRIVATE: i32 = 0x02;
/// Flag `mmap`: pemetaan anonim tidak berdasar berkas (`MAP_ANONYMOUS`).
pub const MAP_ANONYMOUS: i32 = 0x20;
/// Flag `mmap`: tempatkan tepat di alamat `hint` menggantikan reservasi internal (`MAP_FIXED`).
pub const MAP_FIXED: i32 = 0x10;
/// Flag `mmap`: tempatkan tepat di hint tanpa menimpa pemetaan lama (`MAP_FIXED_NOREPLACE`).
pub const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;

/// Flag `openat`: selalu tambah ke akhir berkas saat menulis (`O_APPEND`).
pub const O_APPEND: i32 = 0x400;
/// Flag `openat`: buat berkas jika belum ada (`O_CREAT`).
pub const O_CREAT: i32 = 0x40;
/// Flag `openat`: gagal jika berkas sudah ada saat `O_CREAT` (`O_EXCL`).
pub const O_EXCL: i32 = 0x80;
/// Flag `openat`: pangkas ukuran berkas ke nol (`O_TRUNC`).
pub const O_TRUNC: i32 = 0x200;
/// Flag `openat`: wajib direktori (`O_DIRECTORY`).
pub const O_DIRECTORY: i32 = 0x1_0000;
/// Flag `openat`: hanya baca (`O_RDONLY`).
pub const O_RDONLY: i32 = 0;
/// Flag `openat`: hanya tulis (`O_WRONLY`).
pub const O_WRONLY: i32 = 1;
/// Flag `openat`: baca dan tulis (`O_RDWR`).
pub const O_RDWR: i32 = 2;
/// Flag `openat`: non-blocking (`O_NONBLOCK`).
pub const O_NONBLOCK: i32 = 0x800;
/// Flag `openat`: tutup otomatis saat `execve` (`O_CLOEXEC`).
pub const O_CLOEXEC: i32 = 0x8_0000;
/// Flag `openat`: buka descriptor path tanpa akses isi (`O_PATH`).
pub const O_PATH: i32 = 0x20_0000;

/// Domain socket Unix lokal (`AF_UNIX`).
pub const AF_UNIX: i32 = 1;
/// Tipe socket byte stream (`SOCK_STREAM`).
pub const SOCK_STREAM: i32 = 1;
/// Tipe socket message-boundary (`SOCK_SEQPACKET`).
pub const SOCK_SEQPACKET: i32 = 5;
/// Flag socket non-blocking (`SOCK_NONBLOCK`).
pub const SOCK_NONBLOCK: i32 = 0x800;
/// Flag socket tutup otomatis saat `execve` (`SOCK_CLOEXEC`).
pub const SOCK_CLOEXEC: i32 = 0x8_0000;

/// Flag `recv`: intip data tanpa mengonsumsi (`MSG_PEEK`).
pub const MSG_PEEK: i32 = 0x02;
/// Flag `recv`: buffer control message terpotong (`MSG_CTRUNC`).
pub const MSG_CTRUNC: i32 = 0x08;
/// Flag `recv`: kembalikan panjang datagram penuh meski buffer kecil (`MSG_TRUNC`).
pub const MSG_TRUNC: i32 = 0x20;
/// Flag `recv`/`send`: operasi non-blocking (`MSG_DONTWAIT`).
pub const MSG_DONTWAIT: i32 = 0x40;
/// Flag `send`: jangan kirim sinyal `SIGPIPE` saat peer tutup (`MSG_NOSIGNAL`).
pub const MSG_NOSIGNAL: i32 = 0x4000;

/// Konstanta `shutdown`: tutup baca dan tulis (`SHUT_RDWR`).
pub const SHUT_RDWR: i32 = 2;
/// Kode `ioctl`: baca jumlah byte tersedia di antrean baca (`FIONREAD`).
pub const FIONREAD: usize = 0x541B;

/// Level socket generik untuk `getsockopt`/`cmsg_level` (`SOL_SOCKET`).
pub const SOL_SOCKET: i32 = 1;
/// Opsi socket kredensial peer (`SO_PEERCRED`).
pub const SO_PEERCRED: i32 = 17;
/// Tipe control message transfer file descriptor (`SCM_RIGHTS`).
pub const SCM_RIGHTS: i32 = 1;

/// Perintah `fcntl`: duplikasi fd >= arg (`F_DUPFD`).
pub const F_DUPFD: i32 = 0;
/// Perintah `fcntl`: baca flag descriptor (`F_GETFD`).
pub const F_GETFD: i32 = 1;
/// Perintah `fcntl`: set flag descriptor (`F_SETFD`).
pub const F_SETFD: i32 = 2;
/// Perintah `fcntl`: duplikasi fd >= arg dengan `FD_CLOEXEC` (`F_DUPFD_CLOEXEC`).
pub const F_DUPFD_CLOEXEC: i32 = 1030;
/// Flag descriptor close-on-exec (`FD_CLOEXEC`).
pub const FD_CLOEXEC: i32 = 1;

/// Sinyal penghentian sopan (`SIGTERM`).
pub const SIGTERM: i32 = 15;
/// Sinyal penghentian paksa (`SIGKILL`).
pub const SIGKILL: i32 = 9;

/// Flag `eventfd2`: non-blocking (`EFD_NONBLOCK`).
pub const EFD_NONBLOCK: i32 = 0x800;
/// Flag `eventfd2`: tutup otomatis saat `execve` (`EFD_CLOEXEC`).
pub const EFD_CLOEXEC: i32 = 0x8_0000;

/// Flag `memfd_create`: tutup otomatis saat `execve` (`MFD_CLOEXEC`).
pub const MFD_CLOEXEC: u32 = 0x0001;

/// Flag `pollfd`: data siap dibaca (`POLLIN`).
pub const POLLIN: i16 = 0x0001;
/// Flag `pollfd`: terjadi error pada fd (`POLLERR`).
pub const POLLERR: i16 = 0x0008;
/// Flag `pollfd`: peer menutup koneksi (`POLLHUP`).
pub const POLLHUP: i16 = 0x0010;

/// Konstanta `lseek`: relatif terhadap awal berkas (`SEEK_SET`).
pub const SEEK_SET: i32 = 0;
/// Konstanta `lseek`: relatif terhadap posisi saat ini (`SEEK_CUR`).
pub const SEEK_CUR: i32 = 1;
/// Konstanta `lseek`: relatif terhadap akhir berkas (`SEEK_END`).
pub const SEEK_END: i32 = 2;

/// Kode `arch_prctl`: menetapkan basis register segmen `GS` thread aktif.
pub const ARCH_SET_GS: i32 = 0x1001;
/// Kode `arch_prctl`: membaca basis register segmen `GS` thread aktif.
pub const ARCH_GET_GS: i32 = 0x1004;

/// Flag `clone`: berbagi ruang alamat virtual (`CLONE_VM`).
pub const CLONE_VM: u64 = 0x0000_0100;
/// Flag `clone`: berbagi info filesystem (`CLONE_FS`).
pub const CLONE_FS: u64 = 0x0000_0200;
/// Flag `clone`: berbagi tabel file descriptor (`CLONE_FILES`).
pub const CLONE_FILES: u64 = 0x0000_0400;
/// Flag `clone`: berbagi signal handler (`CLONE_SIGHAND`).
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
/// Flag `clone`: menempatkan thread baru dalam thread group yang sama (`CLONE_THREAD`).
pub const CLONE_THREAD: u64 = 0x0001_0000;
/// Flag `clone`: berbagi nilai sem undo SysV (`CLONE_SYSVSEM`).
pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
/// Flag `clone`: menulis TID child ke `parent_tid` (`CLONE_PARENT_SETTID`).
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
/// Flag `clone`: men-nol-kan `child_tid` dan wake futex saat thread keluar (`CLONE_CHILD_CLEARTID`).
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;

pub(super) const SYS_READ: usize = 0;
pub(super) const SYS_WRITE: usize = 1;
pub(super) const SYS_CLOSE: usize = 3;
pub(super) const SYS_FSTAT: usize = 5;
pub(super) const SYS_POLL: usize = 7;
pub(super) const SYS_LSEEK: usize = 8;
pub(super) const SYS_MMAP: usize = 9;
pub(super) const SYS_MPROTECT: usize = 10;
pub(super) const SYS_MUNMAP: usize = 11;
pub(super) const SYS_MADVISE: usize = 28;
/// Flag `madvise`: lepas halaman fisik anonim agar fault berikutnya terisi nol (`MADV_DONTNEED`).
pub const MADV_DONTNEED: i32 = 4;
pub(super) const SYS_IOCTL: usize = 16;
pub(super) const SYS_PREAD64: usize = 17;
pub(super) const SYS_PWRITE64: usize = 18;
pub(super) const SYS_DUP: usize = 32;
pub(super) const SYS_RT_SIGACTION: usize = 13;
pub(super) const SYS_SCHED_YIELD: usize = 24;
pub(super) const SYS_NANOSLEEP: usize = 35;
pub(super) const SYS_GETPID: usize = 39;
pub(super) const SYS_SOCKET: usize = 41;
pub(super) const SYS_CONNECT: usize = 42;
pub(super) const SYS_SENDTO: usize = 44;
pub(super) const SYS_RECVFROM: usize = 45;
pub(super) const SYS_SENDMSG: usize = 46;
pub(super) const SYS_RECVMSG: usize = 47;
pub(super) const SYS_SHUTDOWN: usize = 48;
pub(super) const SYS_BIND: usize = 49;
pub(super) const SYS_LISTEN: usize = 50;
pub(super) const SYS_GETSOCKNAME: usize = 51;
pub(super) const SYS_GETPEERNAME: usize = 52;
pub(super) const SYS_SETSOCKOPT: usize = 54;
pub(super) const SYS_GETSOCKOPT: usize = 55;
pub(super) const SYS_CLONE: usize = 56;
pub(super) const SYS_EXIT: usize = 60;
pub(super) const SYS_LSTAT: usize = 6;
pub(super) const SYS_DUP2: usize = 33;
pub(super) const SYS_FORK: usize = 57;
pub(super) const SYS_EXECVE: usize = 59;
pub(super) const SYS_WAIT4: usize = 61;
pub(super) const SYS_KILL: usize = 62;
pub(super) const SYS_FCNTL: usize = 72;
pub(super) const SYS_FSYNC: usize = 74;
pub(super) const SYS_FTRUNCATE: usize = 77;
pub(super) const SYS_SYSINFO: usize = 99;
pub(super) const SYS_SIGALTSTACK: usize = 131;
pub(super) const SYS_PRCTL: usize = 157;
pub(super) const SYS_ARCH_PRCTL: usize = 158;
pub(super) const SYS_GETTID: usize = 186;
pub(super) const SYS_SECCOMP: usize = 317;
pub(super) const SYS_FUTEX: usize = 202;
pub(super) const SYS_SCHED_GETAFFINITY: usize = 204;
pub(super) const SYS_GETDENTS64: usize = 217;
pub(super) const SYS_CLOCK_GETTIME: usize = 228;
pub(super) const SYS_EXIT_GROUP: usize = 231;
pub(super) const SYS_OPENAT: usize = 257;
pub(super) const SYS_MKDIRAT: usize = 258;
pub(super) const SYS_UNLINKAT: usize = 263;
pub(super) const SYS_RENAMEAT: usize = 264;
pub(super) const SYS_SYMLINKAT: usize = 266;
pub(super) const SYS_READLINKAT: usize = 267;
pub(super) const SYS_ACCEPT4: usize = 288;
pub(super) const SYS_EVENTFD2: usize = 290;
pub(super) const SYS_PIPE2: usize = 293;
pub(super) const SYS_GETRANDOM: usize = 318;
pub(super) const SYS_MEMFD_CREATE: usize = 319;

/// Flag `unlinkat`: hapus direktori kosong (`AT_REMOVEDIR`).
pub const AT_REMOVEDIR: i32 = 0x200;
/// Mask tipe berkas pada `st_mode` (`S_IFMT`).
pub const S_IFMT: u32 = 0o170000;
/// Tipe berkas direktori (`S_IFDIR`).
pub const S_IFDIR: u32 = 0o040000;
/// Tipe berkas berkas reguler (`S_IFREG`).
pub const S_IFREG: u32 = 0o100000;
/// Tipe berkas symlink (`S_IFLNK`).
pub const S_IFLNK: u32 = 0o120000;

/// StatLayout - Representasi publik `struct stat` Linux x86-64 (144 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatLayout {
    /// ID perangkat penyimpanan.
    pub st_dev: u64,
    /// Nomor inode.
    pub st_ino: u64,
    /// Jumlah hard link.
    pub st_nlink: u64,
    /// Mode izin dan jenis berkas (`S_IF*`).
    pub st_mode: u32,
    /// UID pemilik.
    pub st_uid: u32,
    /// GID pemilik.
    pub st_gid: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// ID perangkat khusus.
    pub st_rdev: u64,
    /// Ukuran berkas dalam byte.
    pub st_size: i64,
    /// Ukuran blok I/O optimal.
    pub st_blksize: i64,
    /// Jumlah blok 512-byte teralokasi.
    pub st_blocks: i64,
    /// Detik akses terakhir (`atime`).
    pub st_atime_sec: i64,
    /// Nanodetik akses terakhir.
    pub st_atime_nsec: i64,
    /// Detik modifikasi terakhir (`mtime`).
    pub st_mtime_sec: i64,
    /// Nanodetik modifikasi terakhir.
    pub st_mtime_nsec: i64,
    /// Detik perubahan status terakhir (`ctime`).
    pub st_ctime_sec: i64,
    /// Nanodetik perubahan status terakhir.
    pub st_ctime_nsec: i64,
    /// Field cadangan ABI x86-64 Linux.
    pub reserved: [i64; 3],
}

const _: () = assert!(core::mem::size_of::<StatLayout>() == 144);
const _: () = assert!(core::mem::offset_of!(StatLayout, st_mode) == 24);
const _: () = assert!(core::mem::offset_of!(StatLayout, st_size) == 48);
const _: () = assert!(core::mem::offset_of!(StatLayout, st_mtime_sec) == 88);
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const FUTEX_WAIT: i32 = 0;
const FUTEX_WAKE: i32 = 1;
const FUTEX_WAIT_PRIVATE: i32 = 128;
const FUTEX_WAKE_PRIVATE: i32 = 129;

/// Flag `rt_sigaction`: gunakan handler 3-argumen `(sig, info, ucontext)`.
pub const SA_SIGINFO: u64 = 0x0000_0004;
/// Flag `sa_flags` agar syscall yang terinterupsi sinyal otomatis diulang (`SA_RESTART`).
pub const SA_RESTART: u64 = 0x1000_0000;
/// Flag `rt_sigaction`: jalankan handler di atas `sigaltstack`.
pub const SA_ONSTACK: u64 = 0x0800_0000;
/// Flag `rt_sigaction`: sertakan trampoline `sa_restorer`.
pub const SA_RESTORER: u64 = 0x0400_0000;

/// SigAction - Layout ABI `struct kernel_sigaction` Linux x86-64 (32 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAction {
    /// Alamat fungsi handler sinyal (`sa_handler` / `sa_sigaction`).
    pub sa_handler: u64,
    /// Bitmask flag (`SA_SIGINFO`, `SA_ONSTACK`, `SA_RESTORER`).
    pub sa_flags: u64,
    /// Alamat trampoline restorer (`__restore_rt`).
    pub sa_restorer: u64,
    /// Bitmask sinyal 64-bit yang diblokir selama handler aktif.
    pub sa_mask: u64,
}

const _: () = assert!(core::mem::size_of::<SigAction>() == 32);
const _: () = assert!(core::mem::offset_of!(SigAction, sa_flags) == 8);
const _: () = assert!(core::mem::offset_of!(SigAction, sa_restorer) == 16);
const _: () = assert!(core::mem::offset_of!(SigAction, sa_mask) == 24);

/// SigAltStack - Layout ABI `stack_t` Linux x86-64 (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAltStack {
    /// Alamat dasar buffer stack alternatif.
    pub ss_sp: u64,
    /// Flag `SS_*` (`0` = aktif).
    pub ss_flags: i32,
    /// Padding penyelarasan 64-bit.
    pub padding0: i32,
    /// Ukuran buffer stack alternatif dalam byte.
    pub ss_size: u64,
}

const _: () = assert!(core::mem::size_of::<SigAltStack>() == 24);
const _: () = assert!(core::mem::offset_of!(SigAltStack, ss_flags) == 8);
const _: () = assert!(core::mem::offset_of!(SigAltStack, ss_size) == 16);

/// LinuxStat - Layout ABI `struct stat` Linux x86-64 (144 byte, `st_size` di offset `0x30`).
#[repr(C)]
pub(super) struct LinuxStat {
    st_dev: u64,
    st_ino: u64,
    st_nlink: u64,
    st_mode: u32,
    st_uid: u32,
    st_gid: u32,
    padding0: u32,
    st_rdev: u64,
    st_size: i64,
    reserved_tail: [u64; 11],
}

const _: () = assert!(core::mem::size_of::<LinuxStat>() == 144);
const _: () = assert!(core::mem::offset_of!(LinuxStat, st_size) == 48);

/// LinuxTimespec - Layout ABI `struct timespec` Linux x86-64 (16 byte).
#[repr(C)]
pub struct LinuxTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const _: () = assert!(core::mem::size_of::<LinuxTimespec>() == 16);

pub(super) fn decode_result(raw: isize) -> Result<usize, Errno> {
    if (-4095..=-1).contains(&raw) {
        let code = i32::try_from(-raw).unwrap_or(Errno::EINVAL.0);
        Err(Errno(code))
    } else {
        usize::try_from(raw).map_err(|_| Errno::EINVAL)
    }
}

/// # Safety
/// Pemanggil bertanggung jawab atas validitas nomor syscall serta seluruh argumen register ABI.
pub(super) unsafe fn syscall1(number: usize, arg1: usize) -> isize {
    let ret: isize;
    // SAFETY: Instruksi `syscall` Linux x86-64 memakai `rax` sebagai nomor & return value,
    // `rdi` sebagai argumen pertama, serta merusak `rcx` dan `r11`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

/// # Safety
/// Pemanggil bertanggung jawab atas validitas nomor syscall serta seluruh argumen register ABI.
pub(super) unsafe fn syscall2(number: usize, arg1: usize, arg2: usize) -> isize {
    let ret: isize;
    // SAFETY: Mengikuti ABI `syscall` Linux x86-64 (`rdi`, `rsi`; clobber `rcx`, `r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

/// # Safety
/// Pemanggil bertanggung jawab atas validitas nomor syscall serta seluruh argumen register ABI.
pub(super) unsafe fn syscall3(number: usize, arg1: usize, arg2: usize, arg3: usize) -> isize {
    let ret: isize;
    // SAFETY: Mengikuti ABI `syscall` Linux x86-64 (`rdi`, `rsi`, `rdx`; clobber `rcx`, `r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

/// # Safety
/// Pemanggil bertanggung jawab atas validitas nomor syscall serta seluruh argumen register ABI.
pub(super) unsafe fn syscall4(number: usize, arg1: usize, arg2: usize, arg3: usize, arg4: usize) -> isize {
    let ret: isize;
    // SAFETY: Mengikuti ABI `syscall` Linux x86-64 (`rdi`, `rsi`, `rdx`, `r10`; clobber `rcx`, `r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            in("r10") arg4,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

/// # Safety
/// Pemanggil bertanggung jawab atas validitas nomor syscall serta seluruh argumen register ABI.
pub(super) unsafe fn syscall5(
    number: usize,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
) -> isize {
    let ret: isize;
    // SAFETY: Mengikuti ABI `syscall` Linux x86-64 (`rdi`, `rsi`, `rdx`, `r10`, `r8`; clobber `rcx`, `r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            in("r10") arg4,
            in("r8") arg5,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

/// # Safety
/// Pemanggil bertanggung jawab atas validitas nomor syscall serta seluruh argumen register ABI.
pub(super) unsafe fn syscall6(
    number: usize,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
    arg6: usize,
) -> isize {
    let ret: isize;
    // SAFETY: Mengikuti ABI `syscall` Linux x86-64 (`rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`; clobber `rcx`, `r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            in("r10") arg4,
            in("r8") arg5,
            in("r9") arg6,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}
































pub(super) const SYS_TGKILL: usize = 234;

















/// PollFdLayout - Layout ABI `struct pollfd` Linux x86-64 (8 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollFdLayout {
    /// File descriptor yang dipantau.
    pub fd: i32,
    /// Bitmask event yang diminta (`POLLIN`, `POLLOUT`, dll.).
    pub events: i16,
    /// Bitmask event hasil kembalian kernel.
    pub revents: i16,
}

const _: () = assert!(core::mem::size_of::<PollFdLayout>() == 8);
const _: () = assert!(core::mem::offset_of!(PollFdLayout, events) == 4);
const _: () = assert!(core::mem::offset_of!(PollFdLayout, revents) == 6);

pub(super) fn i32_as_syscall_arg(val: i32) -> usize {
    usize::from_ne_bytes(i64::from(val).to_ne_bytes())
}

















/// IoVecLayout - Layout ABI `struct iovec` Linux x86-64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoVecLayout {
    /// Alamat buffer data.
    pub iov_base: u64,
    /// Panjang buffer data dalam byte.
    pub iov_len: u64,
}

const _: () = assert!(core::mem::size_of::<IoVecLayout>() == 16);

/// MsgHdrLayout - Layout ABI `struct msghdr` Linux x86-64 (56 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgHdrLayout {
    /// Alamat peer opsional (`0` bila sudah terhubung).
    pub msg_name: u64,
    /// Ukuran `msg_name`.
    pub msg_namelen: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Pointer array `IoVecLayout`.
    pub msg_iov: u64,
    /// Jumlah elemen `IoVecLayout`.
    pub msg_iovlen: u64,
    /// Pointer buffer control message (`CMsgHdrLayout`).
    pub msg_control: u64,
    /// Panjang buffer control message dalam byte.
    pub msg_controllen: u64,
    /// Bitmask flag hasil `recvmsg`.
    pub msg_flags: i32,
    /// Padding penyelarasan 64-bit.
    pub padding1: i32,
}

const _: () = assert!(core::mem::size_of::<MsgHdrLayout>() == 56);
const _: () = assert!(core::mem::offset_of!(MsgHdrLayout, msg_iov) == 16);
const _: () = assert!(core::mem::offset_of!(MsgHdrLayout, msg_control) == 32);
const _: () = assert!(core::mem::offset_of!(MsgHdrLayout, msg_flags) == 48);

/// CMsgHdrLayout - Header ABI `struct cmsghdr` Linux x86-64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMsgHdrLayout {
    /// Total panjang control message termasuk header ini.
    pub cmsg_len: u64,
    /// Level protokol (`SOL_SOCKET`).
    pub cmsg_level: i32,
    /// Tipe control message (`SCM_RIGHTS`).
    pub cmsg_type: i32,
}

const _: () = assert!(core::mem::size_of::<CMsgHdrLayout>() == 16);

/// UCredLayout - Layout ABI `struct ucred` Linux x86-64 (12 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UCredLayout {
    /// PID peer.
    pub pid: i32,
    /// UID peer.
    pub uid: u32,
    /// GID peer.
    pub gid: u32,
}

const _: () = assert!(core::mem::size_of::<UCredLayout>() == 12);







