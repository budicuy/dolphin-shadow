// Copyright (c) budicuy by dolphin developer 2026
//! Ruang nama IPC lintas-proses berbasis direktori prefix yang aman terhadap batas `sun_path` Linux.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use smallvec::SmallVec;

use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{
    AF_UNIX, Errno, FileDescriptor, O_CLOEXEC, O_DIRECTORY, O_PATH, sys_bind, sys_close,
    sys_connect, sys_fstat_info, sys_mkdirat, sys_openat, sys_unlinkat,
};

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;
const SUN_PATH_MAX_DIRECT_BYTES: usize = 100;

/// SockAddrUn - Layout ABI `struct sockaddr_un` Linux x86-64 (110 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

const _: () = assert!(core::mem::size_of::<SockAddrUn>() == 110);

static ACTIVE_IPC_ROOT: FutexLock<Vec<u8>> = FutexLock::new(Vec::new());
static IPC_EXIT_CLEANUP_FN: AtomicUsize = AtomicUsize::new(0);

fn strip_nul(bytes: &[u8]) -> &[u8] {
    match bytes.last() {
        Some(0) => &bytes[..bytes.len().saturating_sub(1)],
        _ => bytes,
    }
}

fn ensure_dir_exists(path_nul: &[u8]) -> Result<(), Errno> {
    let raw = strip_nul(path_nul);
    if raw.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut partial = SmallVec::<[u8; 256]>::new();
    for (idx, &b) in raw.iter().enumerate() {
        if b == b'/' && idx > 0 {
            partial.push(0);
            match sys_mkdirat(FileDescriptor::AT_FDCWD, &partial, 0o700) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(err) => return Err(err),
            }
            partial.pop();
        }
        partial.push(b);
    }
    partial.push(0);
    match sys_mkdirat(FileDescriptor::AT_FDCWD, &partial, 0o700) {
        Ok(()) | Err(Errno::EEXIST) => Ok(()),
        Err(err) => Err(err),
    }
}

fn push_u32_decimal(out: &mut SmallVec<[u8; 128]>, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    if value == 0 {
        out.push(b'0');
        return;
    }
    while value > 0 {
        let digit = (value % 10) as u8;
        digits[count] = b'0'.saturating_add(digit);
        count += 1;
        value /= 10;
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn push_u64_hex16(out: &mut SmallVec<[u8; 32]>, value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in (0..16).rev() {
        let nibble = ((value >> (shift * 4)) & 0xF) as usize;
        out.push(HEX[nibble]);
    }
}

fn build_sockaddr_un(path_bytes: &[u8]) -> Result<(SockAddrUn, u32), Errno> {
    if path_bytes.is_empty() || path_bytes.len() >= 108 {
        return Err(Errno(36)); // ENAMETOOLONG
    }
    let mut addr = SockAddrUn {
        sun_family: u16::try_from(AF_UNIX).map_err(|_| Errno::EINVAL)?,
        sun_path: [0u8; 108],
    };
    addr.sun_path[..path_bytes.len()].copy_from_slice(path_bytes);
    // Panjang = sizeof(sun_family) + panjang path + terminator NUL.
    let addrlen = u32::try_from(2usize.checked_add(path_bytes.len()).and_then(|v| v.checked_add(1)).ok_or(Errno::EOVERFLOW)?)
        .map_err(|_| Errno::EOVERFLOW)?;
    Ok((addr, addrlen))
}

fn with_unix_sockaddr<R>(
    dir_nul: &[u8],
    file_nul: &[u8],
    f: impl FnOnce(&SockAddrUn, u32) -> Result<R, Errno>,
) -> Result<R, Errno> {
    let dir = strip_nul(dir_nul);
    let file = strip_nul(file_nul);
    if dir.is_empty() || file.is_empty() {
        return Err(Errno::EINVAL);
    }

    let direct_len = dir.len().saturating_add(1).saturating_add(file.len());
    if direct_len < SUN_PATH_MAX_DIRECT_BYTES {
        let mut full = SmallVec::<[u8; 128]>::new();
        full.extend_from_slice(dir);
        full.push(b'/');
        full.extend_from_slice(file);
        let (addr, addrlen) = build_sockaddr_un(&full)?;
        return f(&addr, addrlen);
    }

    let mut dir_c = SmallVec::<[u8; 256]>::new();
    dir_c.extend_from_slice(dir);
    dir_c.push(0);
    let dir_fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        &dir_c,
        O_DIRECTORY | O_PATH | O_CLOEXEC,
        0,
    )?;
    let raw_fd = u32::try_from(dir_fd.as_raw()).map_err(|_| {
        let _ = sys_close(dir_fd);
        Errno::EINVAL
    })?;
    let mut proc_path = SmallVec::<[u8; 128]>::new();
    proc_path.extend_from_slice(b"/proc/self/fd/");
    push_u32_decimal(&mut proc_path, raw_fd);
    proc_path.push(b'/');
    proc_path.extend_from_slice(file);
    let res = build_sockaddr_un(&proc_path).and_then(|(addr, addrlen)| f(&addr, addrlen));
    let _ = sys_close(dir_fd);
    res
}

/// set_active_ipc_root - Menetapkan direktori akar namespace IPC untuk proses ini.
///
/// # Parameters
/// - `root`: Path direktori absolut (dengan atau tanpa terminator NUL).
///
/// # Context
/// Dipanggil oleh runner saat boot sebelum menjalankan executable guest.
pub fn set_active_ipc_root(root: &[u8]) {
    let clean = strip_nul(root);
    let mut guard = ACTIVE_IPC_ROOT.lock();
    guard.clear();
    guard.extend_from_slice(clean);
}

/// active_ipc_root - Mengambil salinan direktori akar namespace IPC aktif.
///
/// # Returns
/// `SmallVec<[u8; 256]>` tanpa terminator NUL (kosong bila belum disetel; spill ke heap bila >256 byte).
///
/// # Context
/// Aman dipanggil dari banyak thread karena dilindungi `FutexLock`.
pub fn active_ipc_root() -> SmallVec<[u8; 256]> {
    let guard = ACTIVE_IPC_ROOT.lock();
    let mut out = SmallVec::new();
    out.extend_from_slice(&guard);
    out
}

/// set_exit_cleanup_hook - Mendaftarkan fungsi pembersihan direktori IPC sementara sebelum `exit_group`.
///
/// # Parameters
/// - `hook`: Fungsi bebas argumen yang dijalankan sekali sebelum proses guest berakhir lewat `ExitProcess`.
pub fn set_exit_cleanup_hook(hook: fn()) {
    IPC_EXIT_CLEANUP_FN.store(hook as usize, Ordering::Release);
}

/// run_exit_cleanup_hook - Menjalankan hook pembersihan IPC sementara jika terdaftar (maksimal sekali).
pub fn run_exit_cleanup_hook() {
    let addr = IPC_EXIT_CLEANUP_FN.swap(0, Ordering::AcqRel);
    if addr != 0 {
        // SAFETY: `addr` berasal dari pointer fungsi `fn()` valid pada `set_exit_cleanup_hook`.
        let hook: fn() = unsafe { core::mem::transmute(addr) };
        hook();
    }
}

/// ensure_ipc_subdirs - Membuat direktori akar IPC beserta subdirektori `pipes`, `shm`, dan `proc`.
///
/// # Parameters
/// - `root`: Path direktori akar IPC (dengan atau tanpa terminator NUL).
///
/// # Returns
/// `Ok(())` bila seluruh direktori tersedia.
///
/// # Errors
/// Mengembalikan `Errno` jika pembuatan direktori gagal.
///
/// # Context
/// Aman dipanggil berulang kali (idempotent).
pub fn ensure_ipc_subdirs(root: &[u8]) -> Result<(), Errno> {
    let clean = strip_nul(root);
    if clean.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut buf = SmallVec::<[u8; 256]>::new();
    buf.extend_from_slice(clean);
    buf.push(0);
    ensure_dir_exists(&buf)?;

    for sub in [
        b"/pipes\0".as_slice(),
        b"/shm\0".as_slice(),
        b"/proc\0".as_slice(),
        b"/dev\0".as_slice(),
    ] {
        buf.clear();
        buf.extend_from_slice(clean);
        buf.extend_from_slice(sub);
        ensure_dir_exists(&buf)?;
    }
    Ok(())
}

/// normalize_ipc_object_hash - Menormalisasi nama objek Win32 lalu menghitung hash FNV-1a 64-bit.
///
/// Membuang awalan `\\.\pipe\`, `//./pipe/`, `Global\`, atau `Local\` secara ASCII case-insensitive,
/// lalu mengganti `/` menjadi `\` dan menurunkan huruf ASCII agar deterministik lintas proses.
///
/// # Parameters
/// - `raw`: Nama pipe atau section Win32 mentah.
///
/// # Returns
/// Nilai hash FNV-1a 64-bit.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn normalize_ipc_object_hash(raw: &str) -> u64 {
    let bytes = raw.as_bytes();
    let mut norm = SmallVec::<[u8; 128]>::new();
    for &b in bytes {
        let mapped = if b == b'/' {
            b'\\'
        } else {
            b.to_ascii_lowercase()
        };
        norm.push(mapped);
    }
    let mut slice = norm.as_slice();
    if let Some(rest) = slice.strip_prefix(br"\\.\pipe\") {
        slice = rest;
    } else if let Some(rest) = slice.strip_prefix(br"\dosdevices\global\") {
        slice = rest;
    } else if let Some(rest) = slice.strip_prefix(br"\dosdevices\") {
        slice = rest;
    } else if let Some(rest) = slice.strip_prefix(br"\??\") {
        slice = rest;
    } else if let Some(rest) = slice.strip_prefix(br"\\.\") {
        slice = rest;
    } else if let Some(rest) = slice.strip_prefix(br"\device\") {
        slice = rest;
    } else if let Some(rest) = slice.strip_prefix(br"\basenamedobjects\") {
        slice = rest;
    }
    if let Some(rest) = slice.strip_prefix(br"global\") {
        slice = rest;
    } else if let Some(rest) = slice.strip_prefix(br"local\") {
        slice = rest;
    }
    let mut hash = FNV_OFFSET_BASIS;
    for &b in slice {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// format_pipe_filename - Menghasilkan nama berkas socket `p_<16hex>.sock\0` untuk satu pipe.
///
/// # Parameters
/// - `raw`: Nama pipe Win32 (mis. `\\.\pipe\foo`).
///
/// # Returns
/// `SmallVec<[u8; 32]>` berakhiran NUL dengan panjang tetap 23 byte.
///
/// # Context
/// Fungsi murni tanpa alokasi heap.
pub fn format_pipe_filename(raw: &str) -> SmallVec<[u8; 32]> {
    let mut out = SmallVec::new();
    out.extend_from_slice(b"p_");
    push_u64_hex16(&mut out, normalize_ipc_object_hash(raw));
    out.extend_from_slice(b".sock\0");
    out
}

/// format_shm_filename - Menghasilkan nama berkas backing shared memory `s_<16hex>\0`.
///
/// # Parameters
/// - `raw`: Nama section/file-mapping Win32 (mis. `Local\buf`).
///
/// # Returns
/// `SmallVec<[u8; 32]>` berakhiran NUL dengan panjang tetap 19 byte.
///
/// # Context
/// Fungsi murni tanpa alokasi heap.
pub fn format_shm_filename(raw: &str) -> SmallVec<[u8; 32]> {
    let mut out = SmallVec::new();
    out.extend_from_slice(b"s_");
    push_u64_hex16(&mut out, normalize_ipc_object_hash(raw));
    out.push(0);
    out
}

/// format_driver_sock_filename - Menghasilkan nama berkas socket driver `d_<16hex>.sock\0`.
pub fn format_driver_sock_filename(raw: &str) -> SmallVec<[u8; 32]> {
    let mut out = SmallVec::new();
    out.extend_from_slice(b"d_");
    push_u64_hex16(&mut out, normalize_ipc_object_hash(raw));
    out.extend_from_slice(b".sock\0");
    out
}

/// format_driver_ready_filename - Menghasilkan nama penanda kesiapan driver `r_<16hex>.ready\0`.
pub fn format_driver_ready_filename(raw: &str) -> SmallVec<[u8; 32]> {
    let mut out = SmallVec::new();
    out.extend_from_slice(b"r_");
    push_u64_hex16(&mut out, normalize_ipc_object_hash(raw));
    out.extend_from_slice(b".ready\0");
    out
}

/// bind_unix_socket_in_dir - Mengikat socket `AF_UNIX` ke `file_nul` di dalam `dir_nul`.
///
/// Otomatis beralih ke `/proc/self/fd/<dirfd>/<file>` bila path absolut mendekati batas 108 byte `sun_path`.
///
/// # Parameters
/// - `dir_nul`: Direktori tujuan berakhiran NUL.
/// - `file_nul`: Nama berkas socket (tanpa `/`) berakhiran NUL.
/// - `sock_fd`: Socket `AF_UNIX` yang akan di-bind.
///
/// # Returns
/// `Ok(())` bila bind berhasil.
///
/// # Errors
/// Mengembalikan `Errno` dari `openat` atau `bind`.
///
/// # Context
/// Menjaga isolasi fisik socket di dalam direktori prefix meski path sangat panjang.
pub fn bind_unix_socket_in_dir(
    dir_nul: &[u8],
    file_nul: &[u8],
    sock_fd: FileDescriptor,
) -> Result<(), Errno> {
    with_unix_sockaddr(dir_nul, file_nul, |addr, addrlen| {
        // SAFETY: `addr` adalah `SockAddrUn` terinisialisasi penuh sepanjang 110 byte dan `addrlen <= 110`.
        unsafe { sys_bind(sock_fd, core::ptr::from_ref(addr).cast::<u8>(), addrlen) }
    })
}

/// connect_unix_socket_in_dir - Menghubungkan socket `AF_UNIX` ke `file_nul` di dalam `dir_nul`.
///
/// Otomatis beralih ke `/proc/self/fd/<dirfd>/<file>` bila path absolut mendekati batas 108 byte `sun_path`.
///
/// # Parameters
/// - `dir_nul`: Direktori tempat socket server berada (berakhiran NUL).
/// - `file_nul`: Nama berkas socket (tanpa `/`) berakhiran NUL.
/// - `sock_fd`: Socket `AF_UNIX` client.
///
/// # Returns
/// `Ok(())` bila koneksi berhasil.
///
/// # Errors
/// Mengembalikan `Errno` dari `openat` atau `connect`.
///
/// # Context
/// Aman dipanggil dari thread mana pun tanpa batas panjang path prefix.
pub fn connect_unix_socket_in_dir(
    dir_nul: &[u8],
    file_nul: &[u8],
    sock_fd: FileDescriptor,
) -> Result<(), Errno> {
    with_unix_sockaddr(dir_nul, file_nul, |addr, addrlen| {
        // SAFETY: `addr` adalah `SockAddrUn` terinisialisasi penuh sepanjang 110 byte dan `addrlen <= 110`.
        unsafe { sys_connect(sock_fd, core::ptr::from_ref(addr).cast::<u8>(), addrlen) }
    })
}

/// unlink_in_dir - Menghapus berkas `file_nul` di dalam `dir_nul` menggunakan `dirfd`.
///
/// # Parameters
/// - `dir_nul`: Direktori induk berakhiran NUL.
/// - `file_nul`: Nama berkas yang akan dihapus berakhiran NUL.
///
/// # Returns
/// `Ok(())` bila penghapusan berhasil.
///
/// # Errors
/// Mengembalikan `Errno` dari `openat` atau `unlinkat`.
///
/// # Context
/// Dipakai saat server named pipe menutup instance terakhir untuk membersihkan file socket.
pub fn unlink_in_dir(dir_nul: &[u8], file_nul: &[u8]) -> Result<(), Errno> {
    let dir_fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        dir_nul,
        O_DIRECTORY | O_PATH | O_CLOEXEC,
        0,
    )?;
    let res = sys_unlinkat(dir_fd, file_nul, 0);
    let _ = sys_close(dir_fd);
    res
}

/// stat_inode_in_dir - Membaca `st_ino` filesystem dari `file_nul` di dalam `dir_nul` via `O_PATH`.
///
/// Wajib dipakai untuk socket `AF_UNIX` karena `fstat(listener_fd)` mengembalikan inode `sockfs`,
/// bukan inode entri direktori pada filesystem host.
pub fn stat_inode_in_dir(dir_nul: &[u8], file_nul: &[u8]) -> Option<u64> {
    let dir_fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        dir_nul,
        O_DIRECTORY | O_PATH | O_CLOEXEC,
        0,
    )
    .ok()?;
    let ino = sys_openat(dir_fd, file_nul, O_PATH | O_CLOEXEC, 0)
        .ok()
        .and_then(|entry_fd| {
            let st = sys_fstat_info(entry_fd).ok();
            let _ = sys_close(entry_fd);
            st.map(|s| s.st_ino)
        });
    let _ = sys_close(dir_fd);
    ino
}

/// unlink_if_inode_matches - Menghapus `file_nul` di `dir_nul` hanya jika inode cocok dengan `expected_ino`.
///
/// # Parameters
/// - `dir_nul`: Direktori induk berakhiran NUL.
/// - `file_nul`: Nama berkas berakhiran NUL.
/// - `expected_ino`: Nomor inode (`st_ino`) milik socket yang memang dibuat instance ini.
///
/// # Returns
/// `Ok(())` bila file dihapus atau inode sudah berubah (milik instance baru).
///
/// # Context
/// Mencegah delayed `Drop` sebuah pipe server menghapus socket aktif milik instance baru bernama sama.
pub fn unlink_if_inode_matches(
    dir_nul: &[u8],
    file_nul: &[u8],
    expected_ino: u64,
) -> Result<(), Errno> {
    let dir_fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        dir_nul,
        O_DIRECTORY | O_PATH | O_CLOEXEC,
        0,
    )?;
    let match_res = sys_openat(dir_fd, file_nul, O_PATH | O_CLOEXEC, 0).and_then(|entry_fd| {
        let stat_res = sys_fstat_info(entry_fd);
        let _ = sys_close(entry_fd);
        stat_res.map(|st| st.st_ino == expected_ino)
    });
    let res = match match_res {
        Ok(true) => sys_unlinkat(dir_fd, file_nul, 0),
        Ok(false) | Err(Errno::ENOENT) => Ok(()),
        Err(err) => Err(err),
    };
    let _ = sys_close(dir_fd);
    res
}

#[cfg(test)]
#[path = "namespace_tests.rs"]
mod tests;
