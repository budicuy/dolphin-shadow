// Copyright (c) budicuy by dolphin developer 2026
//! Serialisasi pewarisan handle lintas `exec`, remapping fd bebas bentrok, dan helper `SCM_RIGHTS`.

extern crate alloc;

use alloc::string::String;
use core::fmt::Write as _;
use smallvec::SmallVec;

use crate::platform::syscall::{
    AF_UNIX, CMsgHdrLayout, Errno, FileDescriptor, IoVecLayout, MSG_CTRUNC, MSG_NOSIGNAL,
    MsgHdrLayout, SCM_RIGHTS, SOCK_CLOEXEC, SOCK_SEQPACKET, SOL_SOCKET, sys_close,
    sys_getsockopt_peercred, sys_kill, sys_nanosleep, sys_recvmsg, sys_sendmsg, sys_socket,
};

/// InheritedHandleKind - Jenis objek kernel yang dapat diwariskan lintas `exec` atau `SCM_RIGHTS`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InheritedHandleKind {
    /// Berkas reguler atau pipe anonim (`HandleEntry::File`).
    File = 1,
    /// Named pipe `AF_UNIX` yang sudah terhubung (`HandleEntry::NamedPipe`).
    NamedPipe = 2,
    /// Pemetaan memori bernama atau anonim `memfd` (`HandleEntry::FileMapping`).
    FileMapping = 3,
    /// Event sinkronisasi `/dev/ntsync`.
    NtSyncEvent = 4,
    /// Mutex sinkronisasi `/dev/ntsync`.
    NtSyncMutex = 5,
    /// Semaphore sinkronisasi `/dev/ntsync`.
    NtSyncSemaphore = 6,
}

impl InheritedHandleKind {
    /// from_u32 - Mengonversi tag numerik biner/teks kembali menjadi `InheritedHandleKind`.
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::File),
            2 => Some(Self::NamedPipe),
            3 => Some(Self::FileMapping),
            4 => Some(Self::NtSyncEvent),
            5 => Some(Self::NtSyncMutex),
            6 => Some(Self::NtSyncSemaphore),
            _ => None,
        }
    }
}

/// InheritedHandleSpec - Satu entri handle Win32 beserta descriptor Linux dan metadata pewarisannya.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InheritedHandleSpec {
    /// Nilai `HANDLE` Win64 persis yang harus dipasang di proses anak.
    pub win32_handle: u64,
    /// Jenis objek kernel.
    pub kind: InheritedHandleKind,
    /// File descriptor Linux sumber (induk) atau tujuan (anak setelah remapping).
    pub fd: FileDescriptor,
    /// Metadata spesifik jenis (ukuran untuk `FileMapping`, `is_message_mode` untuk `NamedPipe`).
    pub meta: u64,
}

/// serialize_inherited_handles - Mengodekan daftar `InheritedHandleSpec` menjadi string env.
///
/// Format: `<handle_hex>:<kind_dec>:<fd_dec>:<meta_hex>,...`
///
/// # Parameters
/// - `specs`: Daftar handle yang akan dikirim lewat `WIN64_INHERITED_HANDLES`.
///
/// # Returns
/// String ASCII deterministik siap dioper ke proses anak.
pub fn serialize_inherited_handles(specs: &[InheritedHandleSpec]) -> String {
    let mut out = String::new();
    for (idx, spec) in specs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{:x}:{}:{}:{:x}",
            spec.win32_handle,
            spec.kind as u32,
            spec.fd.as_raw(),
            spec.meta
        );
    }
    out
}

/// parse_inherited_handles - Mengurai nilai `WIN64_INHERITED_HANDLES` menjadi daftar spec.
///
/// Entri rusak atau dengan tag `kind` tidak dikenal diabaikan secara aman tanpa panic.
///
/// # Parameters
/// - `raw`: String ASCII dari environment variable `WIN64_INHERITED_HANDLES`.
///
/// # Returns
/// `SmallVec<[InheritedHandleSpec; 16]>` berisi entri valid.
pub fn parse_inherited_handles(raw: &str) -> SmallVec<[InheritedHandleSpec; 16]> {
    let mut out = SmallVec::new();
    if raw.is_empty() {
        return out;
    }
    for part in raw.split(',') {
        let mut fields = part.split(':');
        let (Some(h_s), Some(k_s), Some(fd_s), Some(m_s), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let Ok(win32_handle) = u64::from_str_radix(h_s, 16) else {
            continue;
        };
        let Ok(kind_num) = k_s.parse::<u32>() else {
            continue;
        };
        let Some(kind) = InheritedHandleKind::from_u32(kind_num) else {
            continue;
        };
        let Ok(fd_raw) = fd_s.parse::<i32>() else {
            continue;
        };
        if fd_raw < 0 {
            continue;
        }
        let Ok(meta) = u64::from_str_radix(m_s, 16) else {
            continue;
        };
        out.push(InheritedHandleSpec {
            win32_handle,
            kind,
            fd: FileDescriptor::from_raw(fd_raw),
            meta,
        });
    }
    out
}

/// plan_pre_exec_fd_remap - Merencanakan nomor fd tujuan bebas bentrok untuk `pre_exec`.
///
/// Seluruh fd tujuan dialokasikan mulai di atas `max(10, max_source_fd + 1)` sehingga `dup2`
/// di dalam `pre_exec` tidak pernah menimpa fd sumber lain yang belum disalin.
///
/// # Parameters
/// - `ntsync_fd`: Descriptor `/dev/ntsync` induk.
/// - `specs`: Daftar handle yang akan diwariskan ke child.
///
/// # Returns
/// Pasangan `(target_ntsync_fd, remapped_specs)` dengan nomor fd tujuan `>= 10` yang unik.
pub fn plan_pre_exec_fd_remap(
    ntsync_fd: FileDescriptor,
    specs: &[InheritedHandleSpec],
) -> (i32, SmallVec<[InheritedHandleSpec; 16]>) {
    let mut max_src = ntsync_fd.as_raw().max(0);
    for spec in specs {
        if spec.fd.as_raw() > max_src {
            max_src = spec.fd.as_raw();
        }
    }
    let mut next_fd = max_src.saturating_add(1).max(10);
    let target_ntsync = next_fd;
    next_fd = next_fd.saturating_add(1);

    let mut remapped = SmallVec::new();
    for spec in specs {
        remapped.push(InheritedHandleSpec {
            win32_handle: spec.win32_handle,
            kind: spec.kind,
            fd: FileDescriptor::from_raw(next_fd),
            meta: spec.meta,
        });
        next_fd = next_fd.saturating_add(1);
    }
    (target_ntsync, remapped)
}

/// IpcDupOpcode - Kode operasi protokol kontrol peer-to-peer `DuplicateHandle`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcDupOpcode {
    /// Kirim satu fd dari proses pemanggil ke proses target, kembalikan `HANDLE` baru.
    PushHandle = 1,
    /// Minta satu fd dari proses sumber berdasarkan `HANDLE` sumber.
    PullHandle = 2,
}

/// Flag internal pada `IpcDupRequest.flags`: tandai handle baru inheritable (untuk `PushHandle`).
const DUP_FLAG_INHERITABLE: u32 = 0x1;
/// Flag internal pada `IpcDupRequest.flags`: tutup handle sumber (untuk `PullHandle`).
const DUP_FLAG_CLOSE_SOURCE: u32 = 0x2;

/// IpcDupRequest - Paket permintaan peer-to-peer fixed-width 32 byte.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcDupRequest {
    /// Kode operasi (`IpcDupOpcode`).
    pub opcode: u32,
    /// Bitmask `DUP_FLAG_*`.
    pub flags: u32,
    /// Handle Win64 sumber (untuk `PullHandle`).
    pub win32_handle: u64,
    /// Tag `InheritedHandleKind` (untuk `PushHandle`).
    pub kind: u32,
    /// Padding penyelarasan 64-bit.
    pub pad: u32,
    /// Metadata spesifik jenis (ukuran mapping / mode pipe).
    pub meta: u64,
}

const _: () = assert!(core::mem::size_of::<IpcDupRequest>() == 32);

/// IpcDupResponse - Paket balasan peer-to-peer fixed-width 32 byte.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpcDupResponse {
    /// `0` bila sukses, kode error negatif Linux bila gagal.
    pub status: i32,
    /// Tag `InheritedHandleKind` (untuk `PullHandle`).
    pub kind: u32,
    /// Handle Win64 baru (untuk `PushHandle`).
    pub win32_handle: u64,
    /// Metadata spesifik jenis.
    pub meta: u64,
    /// Padding penyelarasan 64-bit.
    pub pad: u64,
}

const _: () = assert!(core::mem::size_of::<IpcDupResponse>() == 32);

#[repr(C, align(8))]
struct ScmRightsControl {
    hdr: CMsgHdrLayout,
    fds: [i32; 4],
}

/// format_proc_socket_filename - Menghasilkan nama berkas `<pid>.sock\0` untuk kontrol peer.
pub fn format_proc_socket_filename(pid: u32) -> SmallVec<[u8; 32]> {
    let mut out = SmallVec::new();
    let mut digits = [0u8; 10];
    let mut n = pid;
    let mut count = 0usize;
    if n == 0 {
        out.push(b'0');
    } else {
        while n > 0 {
            digits[count] = b'0'.saturating_add((n % 10) as u8);
            n /= 10;
            count += 1;
        }
        while count > 0 {
            count -= 1;
            out.push(digits[count]);
        }
    }
    out.extend_from_slice(b".sock\0");
    out
}

fn send_packet_with_optional_fd(
    sock: FileDescriptor,
    bytes: &[u8],
    fd_opt: Option<FileDescriptor>,
) -> Result<(), Errno> {
    let mut iov = IoVecLayout {
        iov_base: u64::try_from(bytes.as_ptr().addr()).unwrap_or(0),
        iov_len: u64::try_from(bytes.len()).unwrap_or(0),
    };
    let mut cmsg = ScmRightsControl {
        hdr: CMsgHdrLayout {
            cmsg_len: 20, // sizeof(cmsghdr)=16 + sizeof(i32)=4
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        },
        fds: [-1; 4],
    };
    let (ctrl_ptr, ctrl_len) = if let Some(fd) = fd_opt {
        cmsg.fds[0] = fd.as_raw();
        (
            u64::try_from(core::ptr::from_mut(&mut cmsg).addr()).unwrap_or(0),
            24u64,
        )
    } else {
        (0u64, 0u64)
    };
    let msg = MsgHdrLayout {
        msg_name: 0,
        msg_namelen: 0,
        padding0: 0,
        msg_iov: u64::try_from(core::ptr::from_mut(&mut iov).addr()).unwrap_or(0),
        msg_iovlen: 1,
        msg_control: ctrl_ptr,
        msg_controllen: ctrl_len,
        msg_flags: 0,
        padding1: 0,
    };
    // SAFETY: Buffer stack `iov`, `cmsg`, dan `bytes` hidup sepanjang `sys_sendmsg`.
    let sent = unsafe { sys_sendmsg(sock, &msg, MSG_NOSIGNAL)? };
    if sent != bytes.len() {
        return Err(Errno::EPIPE);
    }
    Ok(())
}

fn recv_packet_with_optional_fd(
    sock: FileDescriptor,
    out_buf: &mut [u8],
) -> Result<(usize, Option<FileDescriptor>), Errno> {
    let mut iov = IoVecLayout {
        iov_base: u64::try_from(out_buf.as_mut_ptr().addr()).unwrap_or(0),
        iov_len: u64::try_from(out_buf.len()).unwrap_or(0),
    };
    let mut cmsg = ScmRightsControl {
        hdr: CMsgHdrLayout {
            cmsg_len: 0,
            cmsg_level: 0,
            cmsg_type: 0,
        },
        fds: [-1; 4],
    };
    let mut msg = MsgHdrLayout {
        msg_name: 0,
        msg_namelen: 0,
        padding0: 0,
        msg_iov: u64::try_from(core::ptr::from_mut(&mut iov).addr()).unwrap_or(0),
        msg_iovlen: 1,
        msg_control: u64::try_from(core::ptr::from_mut(&mut cmsg).addr()).unwrap_or(0),
        msg_controllen: u64::try_from(core::mem::size_of::<ScmRightsControl>()).unwrap_or(32),
        msg_flags: 0,
        padding1: 0,
    };
    // SAFETY: Buffer stack `iov`, `cmsg`, dan `out_buf` writable sepanjang `sys_recvmsg`.
    let n = unsafe { sys_recvmsg(sock, &mut msg, 0)? };
    let mut received_fds = SmallVec::<[FileDescriptor; 4]>::new();
    if msg.msg_controllen >= 20
        && cmsg.hdr.cmsg_level == SOL_SOCKET
        && cmsg.hdr.cmsg_type == SCM_RIGHTS
        && cmsg.hdr.cmsg_len >= 20
        && cmsg.hdr.cmsg_len <= msg.msg_controllen
    {
        let fd_bytes = cmsg.hdr.cmsg_len.saturating_sub(16);
        let fd_count = usize::try_from(fd_bytes / 4).unwrap_or(0).min(cmsg.fds.len());
        for &raw in &cmsg.fds[..fd_count] {
            if raw >= 0 {
                received_fds.push(FileDescriptor::from_raw(raw));
            }
        }
    }
    if (msg.msg_flags & MSG_CTRUNC) != 0 || received_fds.len() > 1 {
        for fd in received_fds {
            let _ = sys_close(fd);
        }
        return Err(Errno::EINVAL);
    }
    Ok((n, received_fds.first().copied()))
}

fn decode_dup_status_error(status: i32) -> Errno {
    Errno(status.checked_abs().unwrap_or(i32::MAX).max(1))
}

const PEER_CONNECT_MAX_WAIT_MS: u64 = 2000;

fn connect_peer_proc_socket_in_dir(
    proc_dir: &[u8],
    target_pid: u32,
    max_wait_ms: u64,
) -> Result<FileDescriptor, Errno> {
    const ESRCH: Errno = Errno(3);
    let sock_file = format_proc_socket_filename(target_pid);
    let pid_i32 = i32::try_from(target_pid).ok();
    let mut waited_ms = 0u64;
    let mut backoff_ms = 1u64;
    loop {
        let cli_fd = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)?;
        match crate::ipc::namespace::connect_unix_socket_in_dir(proc_dir, &sock_file, cli_fd) {
            Ok(()) => return Ok(cli_fd),
            Err(err @ (Errno::ENOENT | Errno::ECONNREFUSED)) => {
                let _ = sys_close(cli_fd);
                if waited_ms >= max_wait_ms {
                    return Err(err);
                }
                if let Some(p) = pid_i32
                    && sys_kill(p, 0) == Err(ESRCH)
                {
                    return Err(ESRCH);
                }
                let step = backoff_ms.min(max_wait_ms.saturating_sub(waited_ms)).max(1);
                let _ = sys_nanosleep(step.saturating_mul(1_000_000));
                waited_ms = waited_ms.saturating_add(step);
                backoff_ms = (backoff_ms.saturating_mul(2)).min(5);
            }
            Err(err) => {
                let _ = sys_close(cli_fd);
                return Err(err);
            }
        }
    }
}

fn connect_peer_proc_socket(target_pid: u32) -> Result<FileDescriptor, Errno> {
    let mut proc_dir = crate::ipc::namespace::active_ipc_root();
    if proc_dir.is_empty() {
        return Err(Errno::ENOENT);
    }
    proc_dir.extend_from_slice(b"/proc\0");
    connect_peer_proc_socket_in_dir(&proc_dir, target_pid, PEER_CONNECT_MAX_WAIT_MS)
}

/// Bit penanda pada metadata `FileMapping` untuk handle read-only lintas proses.
pub(crate) const SHM_READONLY_META_FLAG: u64 = 1u64 << 63;

/// import_handle_fd - Mendaftarkan fd hasil pewarisan / `SCM_RIGHTS` ke `HandleTable` lokal.
pub(crate) fn import_handle_fd(
    kind: InheritedHandleKind,
    fd: FileDescriptor,
    meta: u64,
    inheritable: bool,
) -> Option<u64> {
    use windows_runtime::core::handle_table::HandleEntry;
    use windows_runtime::core::nt_types::{FileDescriptorRaw, FileMappingId};
    use windows_runtime::sync::ntsync::NtSyncObjectId;
    let entry = match kind {
        InheritedHandleKind::File => HandleEntry::File(FileDescriptorRaw(fd.as_raw())),
        InheritedHandleKind::FileMapping => {
            let writable = (meta & SHM_READONLY_META_FLAG) == 0;
            let sz = usize::try_from(meta & !SHM_READONLY_META_FLAG).unwrap_or(0);
            let mid = crate::win32::kernel32::register_inherited_file_mapping(fd, sz, writable);
            HandleEntry::FileMapping(FileMappingId(mid))
        }
        InheritedHandleKind::NamedPipe => {
            let dev_fd = crate::win32::kernel32::with_runtime(|s| s.ntsync.device_fd().as_raw())?;
            let pid = crate::ipc::named_pipe::register_inherited_named_pipe(fd, meta != 0, dev_fd)?;
            HandleEntry::NamedPipe(pid)
        }
        InheritedHandleKind::NtSyncEvent => {
            HandleEntry::NtSyncEvent(NtSyncObjectId(u32::try_from(fd.as_raw()).ok()?))
        }
        InheritedHandleKind::NtSyncMutex => {
            HandleEntry::NtSyncMutex(NtSyncObjectId(u32::try_from(fd.as_raw()).ok()?))
        }
        InheritedHandleKind::NtSyncSemaphore => {
            HandleEntry::NtSyncSemaphore(NtSyncObjectId(u32::try_from(fd.as_raw()).ok()?))
        }
    };
    let inserted = crate::win32::kernel32::with_runtime(|s| s.handles.insert_with_inherit(entry, inheritable))
        .flatten();
    match inserted {
        Some(h) => Some(h.0),
        None => {
            match entry {
                HandleEntry::FileMapping(mid) => crate::win32::kernel32::release_file_mapping(mid.0),
                HandleEntry::NamedPipe(pid) => crate::ipc::named_pipe::release_named_pipe(pid),
                _ => {
                    let _ = sys_close(fd);
                }
            }
            None
        }
    }
}

/// export_handle_fd - Menggandakan fd dari `HANDLE` lokal untuk dikirim melalui `SCM_RIGHTS`.
pub(crate) fn export_handle_fd(handle: u64) -> Option<(InheritedHandleKind, FileDescriptor, u64)> {
    use windows_runtime::core::handle_table::HandleEntry;
    use windows_runtime::core::nt_types::Handle;
    let entry = crate::win32::kernel32::with_runtime(|s| s.handles.get(Handle(handle))).flatten()?;
    match entry {
        HandleEntry::File(raw_fd) => {
            let dup = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(raw_fd.0)).ok()?;
            Some((InheritedHandleKind::File, dup, 0))
        }
        HandleEntry::FileMapping(mid) => {
            let (dup, sz, writable) = crate::win32::kernel32::file_mapping_export_info(mid.0)?;
            let mut meta = u64::try_from(sz).unwrap_or(0) & !SHM_READONLY_META_FLAG;
            if !writable {
                meta |= SHM_READONLY_META_FLAG;
            }
            Some((InheritedHandleKind::FileMapping, dup, meta))
        }
        HandleEntry::NamedPipe(pid) => {
            let (dup, is_msg) = crate::ipc::named_pipe::named_pipe_export_info(pid)?;
            Some((InheritedHandleKind::NamedPipe, dup, u64::from(is_msg)))
        }
        HandleEntry::NtSyncEvent(id) => {
            let dup = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            Some((InheritedHandleKind::NtSyncEvent, dup, 0))
        }
        HandleEntry::NtSyncMutex(id) => {
            let dup = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            Some((InheritedHandleKind::NtSyncMutex, dup, 0))
        }
        HandleEntry::NtSyncSemaphore(id) => {
            let dup = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            Some((InheritedHandleKind::NtSyncSemaphore, dup, 0))
        }
        _ => None,
    }
}

/// push_handle_to_remote - Mengirim fd ke proses peer `target_pid` lewat `SCM_RIGHTS`.
pub fn push_handle_to_remote(
    target_pid: u32,
    kind: InheritedHandleKind,
    fd: FileDescriptor,
    meta: u64,
    inheritable: bool,
) -> Result<u64, Errno> {
    let sock = connect_peer_proc_socket(target_pid)?;
    let req = IpcDupRequest {
        opcode: IpcDupOpcode::PushHandle as u32,
        flags: if inheritable { DUP_FLAG_INHERITABLE } else { 0 },
        win32_handle: 0,
        kind: kind as u32,
        pad: 0,
        meta,
    };
    // SAFETY: `req` adalah struct POD `#[repr(C)]` 32 byte terinisialisasi penuh.
    let req_bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref(&req).cast::<u8>(), core::mem::size_of::<IpcDupRequest>())
    };
    let send_res = send_packet_with_optional_fd(sock, req_bytes, Some(fd));
    if let Err(err) = send_res {
        let _ = sys_close(sock);
        return Err(err);
    }
    let mut rx = [0u8; 32];
    let recv_res = recv_packet_with_optional_fd(sock, &mut rx);
    let _ = sys_close(sock);
    let (n, extra_fd) = recv_res?;
    if let Some(efd) = extra_fd {
        let _ = sys_close(efd);
    }
    if n != 32 {
        return Err(Errno::EINVAL);
    }
    // SAFETY: `rx` berukuran tepat 32 byte dan `IpcDupResponse` berukuran 32 byte `#[repr(C)]`.
    let resp = unsafe { rx.as_ptr().cast::<IpcDupResponse>().read_unaligned() };
    if resp.status != 0 {
        return Err(decode_dup_status_error(resp.status));
    }
    Ok(resp.win32_handle)
}

/// pull_handle_from_remote - Meminta satu fd dari proses peer `source_pid` lewat `SCM_RIGHTS`.
pub fn pull_handle_from_remote(
    source_pid: u32,
    source_handle: u64,
    close_source: bool,
) -> Result<(InheritedHandleKind, FileDescriptor, u64), Errno> {
    let sock = connect_peer_proc_socket(source_pid)?;
    let req = IpcDupRequest {
        opcode: IpcDupOpcode::PullHandle as u32,
        flags: if close_source { DUP_FLAG_CLOSE_SOURCE } else { 0 },
        win32_handle: source_handle,
        kind: 0,
        pad: 0,
        meta: 0,
    };
    // SAFETY: `req` adalah struct POD `#[repr(C)]` 32 byte terinisialisasi penuh.
    let req_bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref(&req).cast::<u8>(), core::mem::size_of::<IpcDupRequest>())
    };
    if let Err(err) = send_packet_with_optional_fd(sock, req_bytes, None) {
        let _ = sys_close(sock);
        return Err(err);
    }
    let mut rx = [0u8; 32];
    let recv_res = recv_packet_with_optional_fd(sock, &mut rx);
    let _ = sys_close(sock);
    let (n, fd_opt) = recv_res?;
    if n != 32 {
        if let Some(fd) = fd_opt {
            let _ = sys_close(fd);
        }
        return Err(Errno::EINVAL);
    }
    // SAFETY: `rx` berukuran tepat 32 byte dan `IpcDupResponse` berukuran 32 byte `#[repr(C)]`.
    let resp = unsafe { rx.as_ptr().cast::<IpcDupResponse>().read_unaligned() };
    if resp.status != 0 {
        if let Some(fd) = fd_opt {
            let _ = sys_close(fd);
        }
        return Err(decode_dup_status_error(resp.status));
    }
    let Some(fd) = fd_opt else {
        return Err(Errno::EINVAL);
    };
    let Some(kind) = InheritedHandleKind::from_u32(resp.kind) else {
        let _ = sys_close(fd);
        return Err(Errno::EINVAL);
    };
    Ok((kind, fd, resp.meta))
}

fn send_dup_response(sock: FileDescriptor, resp: &IpcDupResponse, fd_opt: Option<FileDescriptor>) {
    // SAFETY: `resp` adalah struct POD `#[repr(C)]` 32 byte terinisialisasi penuh.
    let bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref(resp).cast::<u8>(), core::mem::size_of::<IpcDupResponse>())
    };
    let _ = send_packet_with_optional_fd(sock, bytes, fd_opt);
}

/// handle_peer_dup_connection - Melayani satu permintaan `DuplicateHandle` peer pada `conn_fd`.
///
/// Memverifikasi `SO_PEERCRED.uid == expected_uid`, menolak payload salah ukuran atau opcode
/// tidak dikenal, dan selalu menutup fd `SCM_RIGHTS` tak terpakai agar nol kebocoran.
pub fn handle_peer_dup_connection(conn_fd: FileDescriptor, expected_uid: u32) {
    let Ok(cred) = sys_getsockopt_peercred(conn_fd) else {
        return;
    };
    if cred.uid != expected_uid {
        return;
    }
    let mut rx = [0u8; 32];
    let Ok((n, fd_opt)) = recv_packet_with_optional_fd(conn_fd, &mut rx) else {
        return;
    };
    if n != 32 {
        if let Some(fd) = fd_opt {
            let _ = sys_close(fd);
        }
        return;
    }
    // SAFETY: `rx` berukuran tepat 32 byte dan `IpcDupRequest` berukuran 32 byte `#[repr(C)]`.
    let req = unsafe { rx.as_ptr().cast::<IpcDupRequest>().read_unaligned() };
    if req.opcode == IpcDupOpcode::PushHandle as u32 {
        let Some(fd) = fd_opt else {
            send_dup_response(
                conn_fd,
                &IpcDupResponse { status: -22, ..IpcDupResponse::default() },
                None,
            );
            return;
        };
        let Some(kind) = InheritedHandleKind::from_u32(req.kind) else {
            let _ = sys_close(fd);
            send_dup_response(
                conn_fd,
                &IpcDupResponse { status: -22, ..IpcDupResponse::default() },
                None,
            );
            return;
        };
        let inheritable = (req.flags & DUP_FLAG_INHERITABLE) != 0;
        // Tunggu singkat bila proses anak baru saja `bind(<pid>.sock)` sebelum `init_runtime` selesai.
        let mut waited_ms = 0u64;
        while crate::win32::kernel32::with_runtime(|_| ()).is_none() && waited_ms < PEER_CONNECT_MAX_WAIT_MS {
            let _ = sys_nanosleep(1_000_000);
            waited_ms = waited_ms.saturating_add(1);
        }
        if crate::win32::kernel32::with_runtime(|_| ()).is_none() {
            let _ = sys_close(fd);
            send_dup_response(
                conn_fd,
                &IpcDupResponse { status: -11, ..IpcDupResponse::default() },
                None,
            );
            return;
        }
        match import_handle_fd(kind, fd, req.meta, inheritable) {
            Some(h) => send_dup_response(
                conn_fd,
                &IpcDupResponse {
                    status: 0,
                    kind: req.kind,
                    win32_handle: h,
                    meta: req.meta,
                    pad: 0,
                },
                None,
            ),
            None => send_dup_response(
                conn_fd,
                &IpcDupResponse { status: -12, ..IpcDupResponse::default() },
                None,
            ),
        }
    } else if req.opcode == IpcDupOpcode::PullHandle as u32 {
        if let Some(extra) = fd_opt {
            let _ = sys_close(extra);
            send_dup_response(
                conn_fd,
                &IpcDupResponse { status: -22, ..IpcDupResponse::default() },
                None,
            );
            return;
        }
        let Some((kind, dup_fd, meta)) = export_handle_fd(req.win32_handle) else {
            send_dup_response(
                conn_fd,
                &IpcDupResponse { status: -9, ..IpcDupResponse::default() },
                None,
            );
            return;
        };
        if (req.flags & DUP_FLAG_CLOSE_SOURCE) != 0 {
            let _ = crate::win32::kernel32::win64_close_handle(req.win32_handle);
        }
        send_dup_response(
            conn_fd,
            &IpcDupResponse {
                status: 0,
                kind: kind as u32,
                win32_handle: req.win32_handle,
                meta,
                pad: 0,
            },
            Some(dup_fd),
        );
        let _ = sys_close(dup_fd);
    } else {
        if let Some(extra) = fd_opt {
            let _ = sys_close(extra);
        }
        send_dup_response(
            conn_fd,
            &IpcDupResponse { status: -22, ..IpcDupResponse::default() },
            None,
        );
    }
}


#[cfg(test)]
mod tests;
