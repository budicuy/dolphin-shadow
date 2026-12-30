// Copyright (c) budicuy by dolphin developer 2026
//! Syscall socket BSD/AF_UNIX dan pengiriman pesan `SCM_RIGHTS`.

use super::*;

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

