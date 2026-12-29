// Copyright (c) budicuy by dolphin developer 2026
//! Pembungkus raw syscall Linux x86-64 bebas `libc` dengan newtype domain.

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

const SYS_READ: usize = 0;
const SYS_WRITE: usize = 1;
const SYS_CLOSE: usize = 3;
const SYS_FSTAT: usize = 5;
const SYS_POLL: usize = 7;
const SYS_LSEEK: usize = 8;
const SYS_MMAP: usize = 9;
const SYS_MPROTECT: usize = 10;
const SYS_MUNMAP: usize = 11;
const SYS_MADVISE: usize = 28;
/// Flag `madvise`: lepas halaman fisik anonim agar fault berikutnya terisi nol (`MADV_DONTNEED`).
pub const MADV_DONTNEED: i32 = 4;
const SYS_IOCTL: usize = 16;
const SYS_PREAD64: usize = 17;
const SYS_PWRITE64: usize = 18;
const SYS_DUP: usize = 32;
const SYS_RT_SIGACTION: usize = 13;
const SYS_SCHED_YIELD: usize = 24;
const SYS_NANOSLEEP: usize = 35;
const SYS_GETPID: usize = 39;
const SYS_SOCKET: usize = 41;
const SYS_CONNECT: usize = 42;
const SYS_SENDTO: usize = 44;
const SYS_RECVFROM: usize = 45;
const SYS_SENDMSG: usize = 46;
const SYS_RECVMSG: usize = 47;
const SYS_SHUTDOWN: usize = 48;
const SYS_BIND: usize = 49;
const SYS_LISTEN: usize = 50;
const SYS_GETSOCKNAME: usize = 51;
const SYS_GETPEERNAME: usize = 52;
const SYS_SETSOCKOPT: usize = 54;
const SYS_GETSOCKOPT: usize = 55;
const SYS_CLONE: usize = 56;
const SYS_EXIT: usize = 60;
const SYS_LSTAT: usize = 6;
const SYS_DUP2: usize = 33;
const SYS_FORK: usize = 57;
const SYS_EXECVE: usize = 59;
const SYS_WAIT4: usize = 61;
const SYS_KILL: usize = 62;
const SYS_FCNTL: usize = 72;
const SYS_FSYNC: usize = 74;
const SYS_FTRUNCATE: usize = 77;
const SYS_SIGALTSTACK: usize = 131;
const SYS_ARCH_PRCTL: usize = 158;
const SYS_GETTID: usize = 186;
const SYS_FUTEX: usize = 202;
const SYS_GETDENTS64: usize = 217;
const SYS_CLOCK_GETTIME: usize = 228;
const SYS_EXIT_GROUP: usize = 231;
const SYS_OPENAT: usize = 257;
const SYS_MKDIRAT: usize = 258;
const SYS_UNLINKAT: usize = 263;
const SYS_RENAMEAT: usize = 264;
const SYS_SYMLINKAT: usize = 266;
const SYS_READLINKAT: usize = 267;
const SYS_ACCEPT4: usize = 288;
const SYS_EVENTFD2: usize = 290;
const SYS_PIPE2: usize = 293;
const SYS_GETRANDOM: usize = 318;
const SYS_MEMFD_CREATE: usize = 319;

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
struct LinuxStat {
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
struct LinuxTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const _: () = assert!(core::mem::size_of::<LinuxTimespec>() == 16);

fn decode_result(raw: isize) -> Result<usize, Errno> {
    if (-4095..=-1).contains(&raw) {
        let code = i32::try_from(-raw).unwrap_or(Errno::EINVAL.0);
        Err(Errno(code))
    } else {
        usize::try_from(raw).map_err(|_| Errno::EINVAL)
    }
}

/// # Safety
/// Pemanggil bertanggung jawab atas validitas nomor syscall serta seluruh argumen register ABI.
unsafe fn syscall1(number: usize, arg1: usize) -> isize {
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
unsafe fn syscall2(number: usize, arg1: usize, arg2: usize) -> isize {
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
unsafe fn syscall3(number: usize, arg1: usize, arg2: usize, arg3: usize) -> isize {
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
unsafe fn syscall4(number: usize, arg1: usize, arg2: usize, arg3: usize, arg4: usize) -> isize {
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
unsafe fn syscall5(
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
unsafe fn syscall6(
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

/// sys_arch_prctl - Mengatur parameter arsitektur thread (mis. `ARCH_SET_GS`).
///
/// # Parameters
/// - `code`: Kode operasi `arch_prctl`.
/// - `addr`: Nilai alamat basis 64-bit.
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak nilai register.
///
/// # Context
/// Syscall Linux x86-64 `arch_prctl` (`SYS_ARCH_PRCTL`).
pub fn sys_arch_prctl(code: i32, addr: u64) -> Result<(), Errno> {
    let addr_usize = usize::try_from(addr).map_err(|_| Errno::EINVAL)?;
    // SAFETY: Pemanggil menjamin `addr` menunjuk TEB valid selama `GS` digunakan.
    let raw = unsafe {
        syscall2(
            SYS_ARCH_PRCTL,
            usize::from_ne_bytes(i64::from(code).to_ne_bytes()),
            addr_usize,
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_arch_prctl_get_gs - Membaca basis register segmen `GS` thread aktif.
///
/// # Returns
/// Alamat basis `GS` 64-bit (`0` bila belum terpasang).
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak pembacaan.
///
/// # Context
/// Syscall Linux x86-64 `arch_prctl(ARCH_GET_GS, &out)`.
pub fn sys_arch_prctl_get_gs() -> Result<u64, Errno> {
    let mut addr: u64 = 0;
    // SAFETY: `addr` valid di stack sepanjang 8 byte dan writable oleh kernel.
    let raw = unsafe {
        syscall2(
            SYS_ARCH_PRCTL,
            usize::from_ne_bytes(i64::from(ARCH_GET_GS).to_ne_bytes()),
            core::ptr::from_mut(&mut addr).addr(),
        )
    };
    decode_result(raw)?;
    Ok(addr)
}

/// sys_clock_gettime_monotonic_ns - Membaca waktu monotonik kernel dalam nanodetik.
///
/// # Returns
/// Timestamp monotonik `u64` dalam nanodetik.
///
/// # Errors
/// Mengembalikan `Errno` bila syscall gagal atau timestamp negatif.
///
/// # Context
/// Syscall Linux x86-64 `clock_gettime(CLOCK_MONOTONIC, ...)`.
pub fn sys_clock_gettime_monotonic_ns() -> Result<u64, Errno> {
    let mut ts = LinuxTimespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` dialokasikan di stack dan writable sepanjang 16 byte.
    let raw = unsafe {
        syscall2(
            SYS_CLOCK_GETTIME,
            usize::from_ne_bytes(i64::from(CLOCK_MONOTONIC).to_ne_bytes()),
            core::ptr::from_mut(&mut ts).addr(),
        )
    };
    decode_result(raw)?;
    let secs = u64::try_from(ts.tv_sec).map_err(|_| Errno::EINVAL)?;
    let nsecs = u64::try_from(ts.tv_nsec).map_err(|_| Errno::EINVAL)?;
    secs.checked_mul(1_000_000_000)
        .and_then(|ns| ns.checked_add(nsecs))
        .ok_or(Errno::EINVAL)
}

/// sys_getpid - Mengembalikan Process ID Linux saat ini sebagai `u32`.
///
/// # Returns
/// PID proses aktif.
///
/// # Context
/// Syscall Linux x86-64 `getpid` (`SYS_GETPID`).
pub fn sys_getpid() -> u32 {
    // SAFETY: `getpid` tidak mengambil pointer dan selalu berhasil di Linux.
    let raw = unsafe { syscall1(SYS_GETPID, 0) };
    u32::try_from(raw).unwrap_or(0)
}

/// sys_gettid - Mengembalikan Thread ID Linux saat ini sebagai `u32`.
///
/// # Returns
/// TID thread aktif.
///
/// # Context
/// Syscall Linux x86-64 `gettid` (`SYS_GETTID`).
pub fn sys_gettid() -> u32 {
    // SAFETY: `gettid` tidak mengambil pointer dan selalu berhasil di Linux.
    let raw = unsafe { syscall1(SYS_GETTID, 0) };
    u32::try_from(raw).unwrap_or(0)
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

/// sys_nanosleep - Menidurkan thread aktif selama `duration_ns` nanodetik.
///
/// # Parameters
/// - `duration_ns`: Durasi tidur dalam nanodetik.
///
/// # Returns
/// `Ok(())` bila selesai tidur.
///
/// # Errors
/// Mengembalikan `Errno` bila terinterupsi atau nilai tidak valid.
///
/// # Context
/// Syscall Linux x86-64 `nanosleep` (`SYS_NANOSLEEP`).
pub fn sys_nanosleep(duration_ns: u64) -> Result<(), Errno> {
    let secs = i64::try_from(duration_ns / 1_000_000_000).map_err(|_| Errno::EINVAL)?;
    let nsecs = i64::try_from(duration_ns % 1_000_000_000).map_err(|_| Errno::EINVAL)?;
    let req = LinuxTimespec {
        tv_sec: secs,
        tv_nsec: nsecs,
    };
    // SAFETY: `req` valid di stack sepanjang 16 byte dan argumen `rem` adalah null.
    let raw = unsafe { syscall2(SYS_NANOSLEEP, core::ptr::from_ref(&req).addr(), 0) };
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

/// sys_futex_wait - Tidur sampai nilai `*addr` berubah dari `expected` atau timeout habis.
///
/// # Parameters
/// - `addr`: Alamat word atomik 32-bit ter-align 4 byte.
/// - `expected`: Nilai yang dibandingkan secara atomik oleh kernel.
/// - `timeout_ns`: Batas waktu relatif dalam nanodetik (`None` = tak terhingga).
///
/// # Returns
/// `Ok(())` bila dibangunkan oleh `futex_wake`.
///
/// # Errors
/// Mengembalikan `Errno::EAGAIN` bila nilai tidak sama, `Errno::ETIMEDOUT` bila timeout, atau `Errno`.
///
/// # Context
/// Syscall Linux x86-64 `futex(FUTEX_WAIT_PRIVATE)`.
pub fn sys_futex_wait(
    addr: *const AtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), Errno> {
    let ts_storage;
    let ts_addr = match timeout_ns {
        Some(ns) => {
            let secs = i64::try_from(ns / 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            let nsecs = i64::try_from(ns % 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            ts_storage = LinuxTimespec {
                tv_sec: secs,
                tv_nsec: nsecs,
            };
            core::ptr::from_ref(&ts_storage).addr()
        }
        None => 0,
    };
    // SAFETY: `addr` valid & ter-align 4 byte; `ts_storage` hidup selama syscall berlangsung.
    let raw = unsafe {
        syscall4(
            SYS_FUTEX,
            addr.addr(),
            usize::from_ne_bytes(i64::from(FUTEX_WAIT_PRIVATE).to_ne_bytes()),
            usize::try_from(expected).unwrap_or(0),
            ts_addr,
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_futex_wait_cleartid - Menunggu word `CLONE_CHILD_CLEARTID` dengan flag non-private `FUTEX_WAIT`.
///
/// # Parameters
/// - `addr`: Pointer word `child_tid` yang di-nol-kan kernel saat thread keluar.
/// - `expected`: Nilai yang dibandingkan secara atomik sebelum tidur.
/// - `timeout_ns`: Batas waktu relatif dalam nanodetik (`None` = tak terhingga).
///
/// # Returns
/// `Ok(())` bila dibangunkan oleh kernel saat `SYS_EXIT`.
///
/// # Errors
/// Mengembalikan `Errno::EAGAIN` bila nilai sudah berubah, `Errno::ETIMEDOUT`, atau `Errno`.
///
/// # Context
/// Kernel Linux `mm_release()` membangunkan `clear_child_tid` tanpa `FUTEX_PRIVATE_FLAG`,
/// sehingga waiter wajib memakai `FUTEX_WAIT` (0), bukan `FUTEX_WAIT_PRIVATE` (128).
pub fn sys_futex_wait_cleartid(
    addr: *const AtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), Errno> {
    let ts_storage;
    let ts_addr = match timeout_ns {
        Some(ns) => {
            let secs = i64::try_from(ns / 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            let nsecs = i64::try_from(ns % 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            ts_storage = LinuxTimespec {
                tv_sec: secs,
                tv_nsec: nsecs,
            };
            core::ptr::from_ref(&ts_storage).addr()
        }
        None => 0,
    };
    // SAFETY: `addr` valid & ter-align 4 byte; `ts_storage` hidup selama syscall berlangsung.
    let raw = unsafe {
        syscall4(
            SYS_FUTEX,
            addr.addr(),
            usize::from_ne_bytes(i64::from(FUTEX_WAIT).to_ne_bytes()),
            usize::try_from(expected).unwrap_or(0),
            ts_addr,
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_futex_wake - Membangunkan hingga `count` thread yang menunggu pada `addr`.
///
/// # Parameters
/// - `addr`: Alamat word atomik 32-bit yang sama dengan pemanggil `sys_futex_wait`.
/// - `count`: Jumlah maksimum waiter yang dibangunkan (`i32::MAX` untuk semua).
///
/// # Returns
/// Jumlah thread yang berhasil dibangunkan kernel.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak alamat.
///
/// # Context
/// Syscall Linux x86-64 `futex(FUTEX_WAKE_PRIVATE)`.
pub fn sys_futex_wake(addr: *const AtomicU32, count: i32) -> Result<usize, Errno> {
    // SAFETY: `addr` valid & ter-align 4 byte; `FUTEX_WAKE_PRIVATE` tidak mendereferensi pointer lain.
    let raw = unsafe {
        syscall3(
            SYS_FUTEX,
            addr.addr(),
            usize::from_ne_bytes(i64::from(FUTEX_WAKE_PRIVATE).to_ne_bytes()),
            usize::from_ne_bytes(i64::from(count).to_ne_bytes()),
        )
    };
    decode_result(raw)
}

/// sys_clone_thread - Membuat thread OS baru menggunakan stack privat yang sudah dipetakan.
///
/// # Parameters
/// - `flags`: Bitmask `CLONE_*`.
/// - `stack_top`: Batas atas stack child (wajib ter-align 16 byte dan writable).
/// - `parent_tid`: Pointer penerima TID pada parent bila `CLONE_PARENT_SETTID`.
/// - `child_tid`: Pointer futex cleartid bila `CLONE_CHILD_CLEARTID`.
/// - `entry`: Titik masuk thread child yang tidak pernah kembali.
/// - `arg`: Argumen pointer mentah yang diteruskan ke `entry`.
///
/// # Returns
/// TID child pada proses pemanggil.
///
/// # Errors
/// Mengembalikan `Errno` bila alignment invalid atau `clone` ditolak kernel.
///
/// # Safety
/// Pemanggil menjamin `stack_top` valid/writable minimal 16 byte ke bawah, pointer TID valid selama
/// thread aktif, serta `entry` aman dijalankan pada thread baru dengan argumen `arg`.
pub unsafe fn sys_clone_thread(
    flags: u64,
    stack_top: *mut u8,
    parent_tid: *mut u32,
    child_tid: *mut u32,
    entry: extern "C" fn(*mut u8) -> !,
    arg: *mut u8,
) -> Result<u32, Errno> {
    if stack_top.is_null() || (stack_top.addr() & 0xF) != 0 {
        return Err(Errno::EINVAL);
    }
    let flags_usize = usize::try_from(flags).map_err(|_| Errno::EINVAL)?;
    let entry_addr = (entry as *const ()).addr();
    let arg_addr = arg.addr();
    // SAFETY: Pemanggil menjamin minimal 16 byte writable di bawah `stack_top`.
    // Menyimpan `(arg, entry)` di stack child menghindari pembacaan frame stack parent oleh child.
    let child_sp = unsafe {
        let slot_entry = stack_top.byte_sub(8).cast::<usize>();
        let slot_arg = stack_top.byte_sub(16).cast::<usize>();
        slot_entry.write(entry_addr);
        slot_arg.write(arg_addr);
        slot_arg.cast::<u8>()
    };
    let ret: isize;
    // SAFETY: ABI `SYS_CLONE` Linux x86-64: `rdi=flags`, `rsi=child_sp`, `rdx=parent_tid`,
    // `r10=child_tid`, `r8=tls(0)`. Pada branch child (`rax == 0`), `pop rdi; pop rax; call rax`
    // langsung masuk ke `entry(arg)` pada stack child ter-align 16 byte tanpa kembali.
    unsafe {
        asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "pop rdi",
            "pop rax",
            "and rsp, -16",
            "call rax",
            "ud2",
            "2:",
            inlateout("rax") SYS_CLONE => ret,
            in("rdi") flags_usize,
            in("rsi") child_sp.addr(),
            in("rdx") parent_tid.addr(),
            in("r10") child_tid.addr(),
            in("r8") 0usize,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    let tid_usize = decode_result(ret)?;
    u32::try_from(tid_usize).map_err(|_| Errno::EINVAL)
}

/// sys_exit_thread - Mengakhiri hanya thread aktif saat ini (bukan seluruh proses).
///
/// # Parameters
/// - `code`: Exit code thread Linux.
///
/// # Context
/// Syscall Linux x86-64 `exit` (`SYS_EXIT`); tidak pernah kembali.
pub fn sys_exit_thread(code: i32) -> ! {
    // SAFETY: `exit` segera mengakhiri thread saat ini dan tidak pernah kembali.
    let _ = unsafe { syscall1(SYS_EXIT, usize::from_ne_bytes(i64::from(code).to_ne_bytes())) };
    loop {
        core::hint::spin_loop();
    }
}

/// sys_rt_sigaction - Memasang handler sinyal kernel Linux x86-64.
///
/// # Parameters
/// - `sig`: Nomor sinyal POSIX (mis. `11` untuk `SIGSEGV`).
/// - `act`: Pointer `SigAction` baru (boleh null bila hanya membaca).
/// - `old_act`: Pointer keluaran `SigAction` sebelumnya (boleh null).
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` jika nomor sinyal atau argumen ditolak kernel.
///
/// # Safety
/// Pemanggil wajib memastikan `act`/`old_act` valid sesuai ukuran `SigAction` dan handler
/// bersifat async-signal-safe.
pub unsafe fn sys_rt_sigaction(
    sig: i32,
    act: *const SigAction,
    old_act: *mut SigAction,
) -> Result<(), Errno> {
    let sig_usize = usize::from_ne_bytes(i64::from(sig).to_ne_bytes());
    // SAFETY: ABI `SYS_rt_sigaction` Linux x86-64 memakai `sigsetsize = 8`.
    let raw = unsafe { syscall4(SYS_RT_SIGACTION, sig_usize, act.addr(), old_act.addr(), 8) };
    decode_result(raw).map(|_| ())
}

const SYS_TGKILL: usize = 234;

/// sys_tgkill - Mengirim sinyal POSIX ke satu thread spesifik di grup proses aktif.
///
/// # Parameters
/// - `tgid`: Process ID (`sys_getpid()`).
/// - `tid`: Linux thread ID target (`sys_gettid()`).
/// - `sig`: Nomor sinyal POSIX (mis. `12` untuk `SIGUSR2`).
///
/// # Returns
/// `Ok(())` bila kernel menerima pengiriman sinyal.
///
/// # Errors
/// Mengembalikan `Errno` jika `tid` sudah keluar atau parameter tidak valid.
pub fn sys_tgkill(tgid: u32, tid: u32, sig: i32) -> Result<(), Errno> {
    let tgid_u = usize::try_from(tgid).unwrap_or(0);
    let tid_u = usize::try_from(tid).unwrap_or(0);
    let sig_u = usize::from_ne_bytes(i64::from(sig).to_ne_bytes());
    // SAFETY: `SYS_tgkill` tidak mendereferensikan pointer pengguna.
    let raw = unsafe { syscall3(SYS_TGKILL, tgid_u, tid_u, sig_u) };
    decode_result(raw).map(|_| ())
}

/// sys_sigaltstack - Memasang stack alternatif sinyal untuk thread aktif.
///
/// # Parameters
/// - `ss`: Pointer `SigAltStack` baru.
/// - `old_ss`: Pointer keluaran `SigAltStack` sebelumnya (boleh null).
///
/// # Returns
/// `Ok(())` bila berhasil.
///
/// # Errors
/// Mengembalikan `Errno` jika buffer terlalu kecil atau stack sedang dipakai.
///
/// # Safety
/// Buffer `ss.ss_sp..ss.ss_sp + ss.ss_size` wajib valid dan tetap hidup selama handler aktif.
pub unsafe fn sys_sigaltstack(
    ss: *const SigAltStack,
    old_ss: *mut SigAltStack,
) -> Result<(), Errno> {
    // SAFETY: ABI `SYS_sigaltstack` Linux x86-64 meneruskan `(ss, old_ss)`.
    let raw = unsafe { syscall2(SYS_SIGALTSTACK, ss.addr(), old_ss.addr()) };
    decode_result(raw).map(|_| ())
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
/// Dipakai oleh `DeleteFileW` di `win64_api.rs`.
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

/// sys_sched_yield - Menyerahkan sisa kuantum CPU thread aktif ke scheduler Linux.
///
/// # Returns
/// `Ok(())` bila syscall berhasil.
///
/// # Errors
/// Mengembalikan `Errno` jika syscall gagal.
///
/// # Context
/// Dipakai oleh `SwitchToThread`.
pub fn sys_sched_yield() -> Result<(), Errno> {
    // SAFETY: `SYS_sched_yield` tidak mengambil argumen.
    let raw = unsafe { syscall1(SYS_SCHED_YIELD, 0) };
    decode_result(raw).map(|_| ())
}

/// sys_clock_gettime_realtime_ns - Membaca waktu `CLOCK_REALTIME` dalam nanodetik sejak Unix epoch.
///
/// # Returns
/// Nanodetik bertanda sejak 1970-01-01T00:00:00Z.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak pembacaan jam.
///
/// # Context
/// Dipakai oleh `GetSystemTimeAsFileTime`.
pub fn sys_clock_gettime_realtime_ns() -> Result<i128, Errno> {
    let mut ts = LinuxTimespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let clock_usize = usize::from_ne_bytes(i64::from(CLOCK_REALTIME).to_ne_bytes());
    // SAFETY: `ts` valid dan writable pada stack selama `clock_gettime`.
    let raw = unsafe {
        syscall2(
            SYS_CLOCK_GETTIME,
            clock_usize,
            core::ptr::from_mut(&mut ts).addr(),
        )
    };
    decode_result(raw)?;
    Ok(i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec))
}

/// sys_exit_group - Mengakhiri seluruh thread proses dengan exit code `code`.
///
/// # Parameters
/// - `code`: Exit code proses Linux.
///
/// # Context
/// Syscall Linux x86-64 `exit_group` (`SYS_EXIT_GROUP`); tidak pernah kembali.
pub fn sys_exit_group(code: i32) -> ! {
    // SAFETY: `exit_group` segera mengakhiri proses dan tidak pernah kembali.
    let _ = unsafe {
        syscall1(
            SYS_EXIT_GROUP,
            usize::from_ne_bytes(i64::from(code).to_ne_bytes()),
        )
    };
    loop {
        core::hint::spin_loop();
    }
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

/// sys_getrandom - Mengisi `buf` dengan byte acak kriptografis dari kernel Linux.
pub fn sys_getrandom(buf: &mut [u8], flags: u32) -> Result<usize, Errno> {
    // SAFETY: `buf` writable sepanjang `buf.len()`.
    let ret = unsafe { syscall3(SYS_GETRANDOM, buf.as_mut_ptr().addr(), buf.len(), usize::try_from(flags).unwrap_or(0)) };
    decode_result(ret)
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

/// sys_fork - Membuat proses anak Linux (`0` di anak, PID anak di induk).
///
/// # Safety
/// Tidak aman dipanggil jika thread lain memegang lock atau memakai glibc TLS;
/// wajib langsung memanggil `sys_execve` atau `sys_exit_group` di proses anak.
pub unsafe fn sys_fork() -> Result<i32, Errno> {
    // SAFETY: Pemanggil menjamin invarian async-signal-safe sebelum `execve`.
    let ret = unsafe { syscall1(SYS_FORK, 0) };
    let raw = decode_result(ret)?;
    i32::try_from(raw).map_err(|_| Errno::EOVERFLOW)
}

/// sys_execve - Mengganti image proses aktif dengan executable `path_nul`.
///
/// # Safety
/// `argv` dan `envp` wajib diakhiri pointer null dan menunjuk string C valid.
pub unsafe fn sys_execve(
    path_nul: &[u8],
    argv: *const *const u8,
    envp: *const *const u8,
) -> Result<(), Errno> {
    if path_nul.last() != Some(&0) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: Pemanggil menjamin `argv` dan `envp` null-terminated valid.
    let ret = unsafe {
        syscall3(
            SYS_EXECVE,
            path_nul.as_ptr().addr(),
            argv.addr(),
            envp.addr(),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_wait4 - Menunggu status berakhirnya proses anak `pid`.
pub fn sys_wait4(pid: i32, status_out: &mut i32, options: i32) -> Result<i32, Errno> {
    // SAFETY: `status_out` writable 4 byte dan `rusage` null.
    let ret = unsafe {
        syscall4(
            SYS_WAIT4,
            usize::from_ne_bytes(i64::from(pid).to_ne_bytes()),
            core::ptr::from_mut(status_out).addr(),
            usize::from_ne_bytes(i64::from(options).to_ne_bytes()),
            0,
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw).map_err(|_| Errno::EOVERFLOW)
}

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

fn i32_as_syscall_arg(val: i32) -> usize {
    usize::from_ne_bytes(i64::from(val).to_ne_bytes())
}

/// sys_socket - Membuat endpoint socket Linux baru.
pub fn sys_socket(domain: i32, sock_type: i32, protocol: i32) -> Result<FileDescriptor, Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `socket(domain, type, protocol)`.
    let ret = unsafe {
        syscall3(
            SYS_SOCKET,
            i32_as_syscall_arg(domain),
            i32_as_syscall_arg(sock_type),
            i32_as_syscall_arg(protocol),
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw)
        .map(FileDescriptor::from_raw)
        .map_err(|_| Errno::EOVERFLOW)
}

/// sys_connect - Menghubungkan socket ke alamat peer `addr`.
///
/// # Safety
/// `addr` wajib dapat dibaca sepanjang `addrlen` byte (atau null jika `addrlen == 0`).
pub unsafe fn sys_connect(fd: FileDescriptor, addr: *const u8, addrlen: u32) -> Result<(), Errno> {
    // SAFETY: Kontrak pointer `addr` dan `addrlen` dijamin pemanggil.
    let ret = unsafe {
        syscall3(
            SYS_CONNECT,
            i32_as_syscall_arg(fd.as_raw()),
            addr.addr(),
            usize::try_from(addrlen).unwrap_or(0),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_bind - Mengikat socket ke alamat lokal `addr`.
///
/// # Safety
/// `addr` wajib dapat dibaca sepanjang `addrlen` byte.
pub unsafe fn sys_bind(fd: FileDescriptor, addr: *const u8, addrlen: u32) -> Result<(), Errno> {
    // SAFETY: Kontrak pointer `addr` dan `addrlen` dijamin pemanggil.
    let ret = unsafe {
        syscall3(
            SYS_BIND,
            i32_as_syscall_arg(fd.as_raw()),
            addr.addr(),
            usize::try_from(addrlen).unwrap_or(0),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_listen - Menjadikan socket dalam mode listener pasif.
pub fn sys_listen(fd: FileDescriptor, backlog: i32) -> Result<(), Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `listen(fd, backlog)`.
    let ret = unsafe {
        syscall2(
            SYS_LISTEN,
            i32_as_syscall_arg(fd.as_raw()),
            i32_as_syscall_arg(backlog),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_accept4 - Menerima koneksi masuk dengan flag `flags` (`SOCK_CLOEXEC`, dll.).
///
/// # Safety
/// Bila non-null, `addr` harus writable sepanjang `*addrlen` dan `addrlen` valid 4 byte.
pub unsafe fn sys_accept4(
    fd: FileDescriptor,
    addr: *mut u8,
    addrlen: *mut u32,
    flags: i32,
) -> Result<FileDescriptor, Errno> {
    // SAFETY: Kontrak pointer `addr` dan `addrlen` dijamin pemanggil.
    let ret = unsafe {
        syscall4(
            SYS_ACCEPT4,
            i32_as_syscall_arg(fd.as_raw()),
            addr.addr(),
            addrlen.addr(),
            i32_as_syscall_arg(flags),
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw)
        .map(FileDescriptor::from_raw)
        .map_err(|_| Errno::EOVERFLOW)
}

/// sys_sendto - Mengirim datagram atau stream byte melalui socket.
///
/// # Safety
/// `buf` wajib valid dibaca sepanjang `len`; bila non-null, `dest` valid sepanjang `dest_len`.
pub unsafe fn sys_sendto(
    fd: FileDescriptor,
    buf: *const u8,
    len: usize,
    flags: i32,
    dest: *const u8,
    dest_len: u32,
) -> Result<usize, Errno> {
    // SAFETY: Kontrak pointer buffer dan alamat tujuan dijamin pemanggil.
    let ret = unsafe {
        syscall6(
            SYS_SENDTO,
            i32_as_syscall_arg(fd.as_raw()),
            buf.addr(),
            len,
            i32_as_syscall_arg(flags),
            dest.addr(),
            usize::try_from(dest_len).unwrap_or(0),
        )
    };
    decode_result(ret)
}

/// sys_recvfrom - Menerima datagram atau stream byte dari socket.
///
/// # Safety
/// `buf` wajib writable sepanjang `len`; bila non-null, `src`/`src_len` valid sesuai ABI `recvfrom`.
pub unsafe fn sys_recvfrom(
    fd: FileDescriptor,
    buf: *mut u8,
    len: usize,
    flags: i32,
    src: *mut u8,
    src_len: *mut u32,
) -> Result<usize, Errno> {
    // SAFETY: Kontrak pointer buffer dan alamat sumber dijamin pemanggil.
    let ret = unsafe {
        syscall6(
            SYS_RECVFROM,
            i32_as_syscall_arg(fd.as_raw()),
            buf.addr(),
            len,
            i32_as_syscall_arg(flags),
            src.addr(),
            src_len.addr(),
        )
    };
    decode_result(ret)
}

/// sys_shutdown - Menutup arah baca/tulis (`SHUT_RD`/`SHUT_WR`/`SHUT_RDWR`) pada socket.
pub fn sys_shutdown(fd: FileDescriptor, how: i32) -> Result<(), Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `shutdown(fd, how)`.
    let ret = unsafe {
        syscall2(
            SYS_SHUTDOWN,
            i32_as_syscall_arg(fd.as_raw()),
            i32_as_syscall_arg(how),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_getsockname - Membaca alamat lokal socket.
///
/// # Safety
/// Bila non-null, `addr` writable sepanjang `*addrlen` dan `addrlen` valid 4 byte.
pub unsafe fn sys_getsockname(
    fd: FileDescriptor,
    addr: *mut u8,
    addrlen: *mut u32,
) -> Result<(), Errno> {
    // SAFETY: Kontrak pointer `addr` dan `addrlen` dijamin pemanggil.
    let ret = unsafe {
        syscall3(
            SYS_GETSOCKNAME,
            i32_as_syscall_arg(fd.as_raw()),
            addr.addr(),
            addrlen.addr(),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_getpeername - Membaca alamat peer yang terhubung pada socket.
///
/// # Safety
/// Bila non-null, `addr` writable sepanjang `*addrlen` dan `addrlen` valid 4 byte.
pub unsafe fn sys_getpeername(
    fd: FileDescriptor,
    addr: *mut u8,
    addrlen: *mut u32,
) -> Result<(), Errno> {
    // SAFETY: Kontrak pointer `addr` dan `addrlen` dijamin pemanggil.
    let ret = unsafe {
        syscall3(
            SYS_GETPEERNAME,
            i32_as_syscall_arg(fd.as_raw()),
            addr.addr(),
            addrlen.addr(),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_setsockopt - Mengatur opsi socket Linux.
///
/// # Safety
/// Bila non-null, `optval` valid dibaca sepanjang `optlen` byte.
pub unsafe fn sys_setsockopt(
    fd: FileDescriptor,
    level: i32,
    optname: i32,
    optval: *const u8,
    optlen: u32,
) -> Result<(), Errno> {
    // SAFETY: Kontrak pointer `optval` dan `optlen` dijamin pemanggil.
    let ret = unsafe {
        syscall5(
            SYS_SETSOCKOPT,
            i32_as_syscall_arg(fd.as_raw()),
            i32_as_syscall_arg(level),
            i32_as_syscall_arg(optname),
            optval.addr(),
            usize::try_from(optlen).unwrap_or(0),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_getsockopt - Membaca opsi socket Linux.
///
/// # Safety
/// Bila non-null, `optval` writable sepanjang `*optlen` dan `optlen` valid 4 byte.
pub unsafe fn sys_getsockopt(
    fd: FileDescriptor,
    level: i32,
    optname: i32,
    optval: *mut u8,
    optlen: *mut u32,
) -> Result<(), Errno> {
    // SAFETY: Kontrak pointer `optval` dan `optlen` dijamin pemanggil.
    let ret = unsafe {
        syscall5(
            SYS_GETSOCKOPT,
            i32_as_syscall_arg(fd.as_raw()),
            i32_as_syscall_arg(level),
            i32_as_syscall_arg(optname),
            optval.addr(),
            optlen.addr(),
        )
    };
    decode_result(ret).map(|_| ())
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

/// sys_eventfd2 - Membuat objek `eventfd` kernel Linux untuk pembatalan `poll`.
///
/// # Parameters
/// - `initval`: Nilai counter awal 32-bit.
/// - `flags`: Kombinasi `EFD_NONBLOCK` / `EFD_CLOEXEC`.
///
/// # Returns
/// `Ok(FileDescriptor)` jika berhasil.
///
/// # Errors
/// Mengembalikan `Errno` dari kernel jika pembuatan gagal.
///
/// # Context
/// Dipakai oleh named pipe untuk membangunkan `poll` secara instan saat `CloseHandle`/`DisconnectNamedPipe`.
pub fn sys_eventfd2(initval: u32, flags: i32) -> Result<FileDescriptor, Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `eventfd2(initval, flags)`.
    let ret = unsafe {
        syscall2(
            SYS_EVENTFD2,
            usize::try_from(initval).unwrap_or(0),
            i32_as_syscall_arg(flags),
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw)
        .map(FileDescriptor::from_raw)
        .map_err(|_| Errno::EOVERFLOW)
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

/// sys_sendmsg - Mengirim pesan beserta ancillary data (`SCM_RIGHTS`) pada socket Linux.
///
/// # Safety
/// Seluruh pointer di dalam `msg` (`msg_iov`, `msg_control`) wajib valid selama syscall.
pub unsafe fn sys_sendmsg(
    fd: FileDescriptor,
    msg: *const MsgHdrLayout,
    flags: i32,
) -> Result<usize, Errno> {
    // SAFETY: Kontrak pointer `msg` dan buffer turunannya dijamin pemanggil.
    let ret = unsafe {
        syscall3(
            SYS_SENDMSG,
            i32_as_syscall_arg(fd.as_raw()),
            msg.addr(),
            i32_as_syscall_arg(flags),
        )
    };
    decode_result(ret)
}

/// sys_recvmsg - Menerima pesan beserta ancillary data (`SCM_RIGHTS`) pada socket Linux.
///
/// # Safety
/// Seluruh pointer di dalam `msg` (`msg_iov`, `msg_control`) wajib writable selama syscall.
pub unsafe fn sys_recvmsg(
    fd: FileDescriptor,
    msg: *mut MsgHdrLayout,
    flags: i32,
) -> Result<usize, Errno> {
    // SAFETY: Kontrak pointer `msg` dan buffer turunannya dijamin pemanggil.
    let ret = unsafe {
        syscall3(
            SYS_RECVMSG,
            i32_as_syscall_arg(fd.as_raw()),
            msg.addr(),
            i32_as_syscall_arg(flags),
        )
    };
    decode_result(ret)
}

/// sys_kill - Mengirim sinyal POSIX (`SIGTERM`/`SIGKILL`) ke proses `pid`.
pub fn sys_kill(pid: i32, sig: i32) -> Result<(), Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `kill(pid, sig)`.
    let ret = unsafe {
        syscall2(
            SYS_KILL,
            i32_as_syscall_arg(pid),
            i32_as_syscall_arg(sig),
        )
    };
    decode_result(ret).map(|_| ())
}

/// sys_getsockopt_peercred - Membaca kredensial peer (`SO_PEERCRED`) pada socket `AF_UNIX`.
pub fn sys_getsockopt_peercred(fd: FileDescriptor) -> Result<UCredLayout, Errno> {
    let mut cred = UCredLayout::default();
    let mut len = u32::try_from(core::mem::size_of::<UCredLayout>()).unwrap_or(12);
    // SAFETY: `cred` writable 12 byte dan `len` writable 4 byte sesuai ABI `SO_PEERCRED`.
    unsafe {
        sys_getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            core::ptr::from_mut(&mut cred).cast::<u8>(),
            &mut len,
        )?;
    }
    Ok(cred)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_clock_pid_tid_and_mmap_round_trip_succeed() {
        let first_ns = match sys_clock_gettime_monotonic_ns() {
            Ok(ns) => ns,
            Err(err) => panic!("expected monotonic clock read, got: {err:?}"),
        };
        let second_ns = match sys_clock_gettime_monotonic_ns() {
            Ok(ns) => ns,
            Err(err) => panic!("expected second monotonic clock read, got: {err:?}"),
        };
        assert!(first_ns > 0);
        assert!(second_ns >= first_ns);
        assert!(sys_getpid() > 0);
        assert!(sys_gettid() > 0);

        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant 4096 must be non-zero");
        };
        let mapped = match sys_mmap(
            None,
            page_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => panic!("expected mmap success, got: {err:?}"),
        };

        // SAFETY: `mapped` baru dipetakan dengan `PROT_READ | PROT_WRITE` sepanjang 4096 byte.
        unsafe {
            mapped.as_ptr().write(0x5A);
            assert_eq!(mapped.as_ptr().read(), 0x5A);
        }
        assert_eq!(sys_mprotect(mapped, page_len, PROT_READ), Ok(()));
        assert_eq!(sys_munmap(mapped, page_len), Ok(()));
    }

    #[test]
    fn syscall_openat_nonexistent_path_returns_enoent() {
        assert_eq!(
            sys_openat(
                FileDescriptor::AT_FDCWD,
                b"/nonexistent_win64_test_path\0",
                O_RDONLY,
                0
            ),
            Err(Errno::ENOENT)
        );
    }

    #[test]
    fn syscall_dup_creates_independent_descriptor() {
        let Ok(dup_fd) = sys_dup(FileDescriptor::STANDARD_OUTPUT) else {
            panic!("expected dup(stdout) success");
        };
        assert_ne!(dup_fd.as_raw(), FileDescriptor::STANDARD_OUTPUT.as_raw());
        assert_eq!(sys_close(dup_fd), Ok(()));
    }

    #[test]
    fn syscall_futex_wait_returns_eagain_on_mismatch_and_times_out() {
        let word = AtomicU32::new(7);
        assert_eq!(sys_futex_wait(&word, 99, None), Err(Errno::EAGAIN));
        assert_eq!(
            sys_futex_wait(&word, 7, Some(2_000_000)),
            Err(Errno::ETIMEDOUT)
        );
        assert_eq!(sys_futex_wake(&word, 1), Ok(0));
    }

    #[test]
    fn syscall_sched_yield_and_realtime_clock_succeed() {
        assert_eq!(sys_sched_yield(), Ok(()));
        let now = match sys_clock_gettime_realtime_ns() {
            Ok(ns) => ns,
            Err(err) => panic!("expected realtime clock read: {err:?}"),
        };
        assert!(now > 1_700_000_000_000_000_000i128);
    }

    #[test]
    fn syscall_pread64_and_pwrite64_read_write_at_offset_without_moving_cursor() {
        let path = b"/tmp/win64_m5_pread_pwrite_test.bin\0";
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path, 0);
        let Ok(fd) = sys_openat(
            FileDescriptor::AT_FDCWD,
            path,
            O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o600,
        ) else {
            panic!("openat temp file failed");
        };
        assert_eq!(sys_write(fd, b"abcdef"), Ok(6));
        assert_eq!(sys_lseek(fd, 1, SEEK_SET), Ok(1));
        assert_eq!(sys_pwrite64(fd, b"XY", 2), Ok(2));
        let mut out = [0u8; 6];
        assert_eq!(sys_pread64(fd, &mut out, 0), Ok(6));
        assert_eq!(&out, b"abXYef");
        // Cursor file wajib tetap berada di posisi 1.
        assert_eq!(sys_lseek(fd, 0, SEEK_CUR), Ok(1));
        let _ = sys_close(fd);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path, 0);
    }

    #[test]
    fn syscall_fcntl_sendmsg_recvmsg_scm_rights_and_peercred_round_trip() {
        let pid = sys_getpid();
        let mut dir = smallvec::SmallVec::<[u8; 128]>::new();
        dir.extend_from_slice(b"/tmp/win64_scm_test_");
        let mut digits = [0u8; 12];
        let mut n = pid;
        let mut pos = 0usize;
        if n == 0 {
            digits[0] = b'0';
            pos = 1;
        } else {
            while n > 0 {
                digits[pos] = b'0'.saturating_add((n % 10) as u8);
                n /= 10;
                pos += 1;
            }
        }
        while pos > 0 {
            pos -= 1;
            dir.push(digits[pos]);
        }
        let mut dir_nul = dir.clone();
        dir_nul.push(0);
        let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &dir_nul, 0o700);
        let sock_file = b"scm.sock\0";

        let Ok(srv_fd) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
            panic!("server socket failed");
        };
        let Ok(cli_fd) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
            panic!("client socket failed");
        };
        let _ = crate::ipc_namespace::unlink_in_dir(&dir_nul, sock_file);
        assert_eq!(crate::ipc_namespace::bind_unix_socket_in_dir(&dir_nul, sock_file, srv_fd), Ok(()));
        assert_eq!(sys_listen(srv_fd, 2), Ok(()));
        assert_eq!(crate::ipc_namespace::connect_unix_socket_in_dir(&dir_nul, sock_file, cli_fd), Ok(()));
        // SAFETY: Argumen null valid untuk `accept4`.
        let Ok(acc_fd) = (unsafe {
            sys_accept4(srv_fd, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC)
        }) else {
            panic!("accept4 failed");
        };

        let Ok(cred) = sys_getsockopt_peercred(acc_fd) else {
            panic!("SO_PEERCRED failed");
        };
        assert_eq!(u32::try_from(cred.pid).ok(), Some(pid));

        let Ok(mem_fd) = sys_memfd_create(b"scm-mem\0", MFD_CLOEXEC) else {
            panic!("memfd_create failed");
        };
        assert_eq!(sys_ftruncate(mem_fd, 64), Ok(()));
        assert_eq!(sys_write(mem_fd, b"SCM-OK"), Ok(6));

        let fd_flags = sys_fcntl(mem_fd, F_GETFD, 0);
        assert_eq!(fd_flags, Ok(FD_CLOEXEC));
        assert_eq!(sys_fcntl(mem_fd, F_SETFD, 0), Ok(0));
        assert_eq!(sys_fcntl(mem_fd, F_GETFD, 0), Ok(0));

        let payload = [0xABu8; 4];
        let mut iov_tx = IoVecLayout {
            iov_base: payload.as_ptr().addr() as u64,
            iov_len: payload.len() as u64,
        };
        #[repr(C, align(8))]
        struct CMsgBuf {
            hdr: CMsgHdrLayout,
            fd_raw: i32,
            pad: i32,
        }
        let mut cmsg_tx = CMsgBuf {
            hdr: CMsgHdrLayout {
                cmsg_len: 20, // sizeof(cmsghdr)=16 + sizeof(int)=4
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            },
            fd_raw: mem_fd.as_raw(),
            pad: 0,
        };
        let msg_tx = MsgHdrLayout {
            msg_name: 0,
            msg_namelen: 0,
            padding0: 0,
            msg_iov: core::ptr::from_mut(&mut iov_tx).addr() as u64,
            msg_iovlen: 1,
            msg_control: core::ptr::from_mut(&mut cmsg_tx).addr() as u64,
            msg_controllen: 24,
            msg_flags: 0,
            padding1: 0,
        };
        // SAFETY: Seluruh buffer stack hidup selama `sys_sendmsg`.
        assert_eq!(unsafe { sys_sendmsg(cli_fd, &msg_tx, MSG_NOSIGNAL) }, Ok(4));

        let mut rx_payload = [0u8; 4];
        let mut iov_rx = IoVecLayout {
            iov_base: rx_payload.as_mut_ptr().addr() as u64,
            iov_len: rx_payload.len() as u64,
        };
        let mut cmsg_rx = CMsgBuf {
            hdr: CMsgHdrLayout {
                cmsg_len: 0,
                cmsg_level: 0,
                cmsg_type: 0,
            },
            fd_raw: -1,
            pad: 0,
        };
        let mut msg_rx = MsgHdrLayout {
            msg_name: 0,
            msg_namelen: 0,
            padding0: 0,
            msg_iov: core::ptr::from_mut(&mut iov_rx).addr() as u64,
            msg_iovlen: 1,
            msg_control: core::ptr::from_mut(&mut cmsg_rx).addr() as u64,
            msg_controllen: 24,
            msg_flags: 0,
            padding1: 0,
        };
        // SAFETY: Seluruh buffer stack writable dan hidup selama `sys_recvmsg`.
        assert_eq!(unsafe { sys_recvmsg(acc_fd, &mut msg_rx, 0) }, Ok(4));
        assert_eq!(rx_payload, [0xABu8; 4]);
        assert!(cmsg_rx.fd_raw >= 0);
        assert_ne!(cmsg_rx.fd_raw, mem_fd.as_raw());
        let recv_fd = FileDescriptor::from_raw(cmsg_rx.fd_raw);
        let mut text = [0u8; 6];
        assert_eq!(sys_pread64(recv_fd, &mut text, 0), Ok(6));
        assert_eq!(&text, b"SCM-OK");

        let _ = sys_close(recv_fd);
        let _ = sys_close(mem_fd);
        let _ = sys_close(acc_fd);
        let _ = sys_close(cli_fd);
        let _ = sys_close(srv_fd);
        let _ = crate::ipc_namespace::unlink_in_dir(&dir_nul, sock_file);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &dir_nul, AT_REMOVEDIR);
    }
}
