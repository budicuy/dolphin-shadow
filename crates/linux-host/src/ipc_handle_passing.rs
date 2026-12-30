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
        match crate::ipc_namespace::connect_unix_socket_in_dir(proc_dir, &sock_file, cli_fd) {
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
    let mut proc_dir = crate::ipc_namespace::active_ipc_root();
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
            let mid = crate::kernel32_wave3a::register_inherited_file_mapping(fd, sz, writable);
            HandleEntry::FileMapping(FileMappingId(mid))
        }
        InheritedHandleKind::NamedPipe => {
            let dev_fd = crate::win64_api::with_runtime(|s| s.ntsync.device_fd().as_raw())?;
            let pid = crate::cef_os_wave5b::register_inherited_named_pipe(fd, meta != 0, dev_fd)?;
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
    let inserted = crate::win64_api::with_runtime(|s| s.handles.insert_with_inherit(entry, inheritable))
        .flatten();
    match inserted {
        Some(h) => Some(h.0),
        None => {
            match entry {
                HandleEntry::FileMapping(mid) => crate::kernel32_wave3a::release_file_mapping(mid.0),
                HandleEntry::NamedPipe(pid) => crate::cef_os_wave5b::release_named_pipe(pid),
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
    let entry = crate::win64_api::with_runtime(|s| s.handles.get(Handle(handle))).flatten()?;
    match entry {
        HandleEntry::File(raw_fd) => {
            let dup = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(raw_fd.0)).ok()?;
            Some((InheritedHandleKind::File, dup, 0))
        }
        HandleEntry::FileMapping(mid) => {
            let (dup, sz, writable) = crate::kernel32_wave3a::file_mapping_export_info(mid.0)?;
            let mut meta = u64::try_from(sz).unwrap_or(0) & !SHM_READONLY_META_FLAG;
            if !writable {
                meta |= SHM_READONLY_META_FLAG;
            }
            Some((InheritedHandleKind::FileMapping, dup, meta))
        }
        HandleEntry::NamedPipe(pid) => {
            let (dup, is_msg) = crate::cef_os_wave5b::named_pipe_export_info(pid)?;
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
        while crate::win64_api::with_runtime(|_| ()).is_none() && waited_ms < PEER_CONNECT_MAX_WAIT_MS {
            let _ = sys_nanosleep(1_000_000);
            waited_ms = waited_ms.saturating_add(1);
        }
        if crate::win64_api::with_runtime(|_| ()).is_none() {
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
            let _ = crate::win64_api::win64_close_handle(req.win32_handle);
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
mod tests {
    use super::{
        InheritedHandleKind, InheritedHandleSpec, IpcDupResponse, decode_dup_status_error,
        format_proc_socket_filename, handle_peer_dup_connection, parse_inherited_handles,
        plan_pre_exec_fd_remap, pull_handle_from_remote, push_handle_to_remote,
        recv_packet_with_optional_fd, send_packet_with_optional_fd, serialize_inherited_handles,
    };
    use crate::platform::syscall::{Errno, FileDescriptor};

    #[test]
    fn ipc_handle_passing_round_trips_specs_and_avoids_fd_collisions() {
        let specs = [
            InheritedHandleSpec {
                win32_handle: 0x0000_0004,
                kind: InheritedHandleKind::FileMapping,
                fd: FileDescriptor::from_raw(5),
                meta: 65536,
            },
            InheritedHandleSpec {
                win32_handle: 0x0001_0008,
                kind: InheritedHandleKind::NtSyncEvent,
                fd: FileDescriptor::from_raw(10),
                meta: 0,
            },
            InheritedHandleSpec {
                win32_handle: 0x0002_000C,
                kind: InheritedHandleKind::NamedPipe,
                fd: FileDescriptor::from_raw(11),
                meta: 1,
            },
            InheritedHandleSpec {
                win32_handle: 0x0000_0010,
                kind: InheritedHandleKind::File,
                fd: FileDescriptor::from_raw(12),
                meta: 0,
            },
        ];
        let encoded = serialize_inherited_handles(&specs);
        let decoded = parse_inherited_handles(&encoded);
        assert_eq!(decoded.as_slice(), &specs);

        // Input rusak wajib diabaikan tanpa panic.
        let garbage = parse_inherited_handles("bad,1:99:5:0,zzzz:1:5:0,4:1:5:0");
        assert_eq!(garbage.len(), 1);
        assert_eq!(garbage[0].win32_handle, 4);

        let (ntsync_target, remapped) =
            plan_pre_exec_fd_remap(FileDescriptor::from_raw(3), &specs);
        assert!(ntsync_target >= 10);
        let mut seen = smallvec::SmallVec::<[i32; 8]>::new();
        seen.push(ntsync_target);
        for item in &remapped {
            assert!(item.fd.as_raw() >= 10);
            assert!(!seen.contains(&item.fd.as_raw()));
            seen.push(item.fd.as_raw());
        }
    }

    #[test]
    fn ipc_peer_dup_pushes_pulls_closes_source_and_rejects_bad_uid_or_payload() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let pid = crate::platform::syscall::sys_getpid();
        let mut root = smallvec::SmallVec::<[u8; 128]>::new();
        root.extend_from_slice(b"/tmp/win64_pdup_");
        let mut d = [0u8; 12];
        let mut n = pid;
        let mut p = 0usize;
        if n == 0 {
            d[0] = b'0';
            p = 1;
        } else {
            while n > 0 {
                d[p] = b'0'.saturating_add((n % 10) as u8);
                n /= 10;
                p += 1;
            }
        }
        while p > 0 {
            p -= 1;
            root.push(d[p]);
        }
        let prev_root = crate::ipc_namespace::active_ipc_root();
        crate::ipc_namespace::set_active_ipc_root(&root);
        if let Err(err) = crate::ipc_namespace::ensure_ipc_subdirs(&root) {
            panic!("ensure_ipc_subdirs failed: {err:?}");
        }
        let mut proc_dir = root.clone();
        proc_dir.extend_from_slice(b"/proc\0");
        let sock_file = format_proc_socket_filename(pid);
        let _ = crate::ipc_namespace::unlink_in_dir(&proc_dir, &sock_file);

        let Ok(srv_fd) = crate::platform::syscall::sys_socket(
            crate::platform::syscall::AF_UNIX,
            crate::platform::syscall::SOCK_SEQPACKET | crate::platform::syscall::SOCK_CLOEXEC,
            0,
        ) else {
            panic!("socket failed");
        };
        assert_eq!(
            crate::ipc_namespace::bind_unix_socket_in_dir(&proc_dir, &sock_file, srv_fd),
            Ok(())
        );
        assert_eq!(crate::platform::syscall::sys_listen(srv_fd, 4), Ok(()));

        // Uji push_handle_to_remote ke PID tidak ada -> Err tanpa crash/SIGPIPE.
        let Ok(dummy_mem) = crate::platform::syscall::sys_memfd_create(b"pdup-dummy\0", crate::platform::syscall::MFD_CLOEXEC) else {
            panic!("memfd failed");
        };
        assert_eq!(crate::platform::syscall::sys_ftruncate(dummy_mem, 64), Ok(()));
        assert_eq!(crate::platform::syscall::sys_write(dummy_mem, b"peer-data"), Ok(9));
        assert!(push_handle_to_remote(999_999, InheritedHandleKind::FileMapping, dummy_mem, 64, false).is_err());

        static SRV_FD_RAW: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(-1);
        static EXPECT_UID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        SRV_FD_RAW.store(srv_fd.as_raw(), core::sync::atomic::Ordering::Release);
        let my_uid = crate::platform::syscall::sys_socket(
            crate::platform::syscall::AF_UNIX,
            crate::platform::syscall::SOCK_SEQPACKET | crate::platform::syscall::SOCK_CLOEXEC,
            0,
        )
        .ok()
        .and_then(|tmp| {
            crate::ipc_namespace::connect_unix_socket_in_dir(&proc_dir, &sock_file, tmp).ok()?;
            let c = crate::platform::syscall::sys_getsockopt_peercred(tmp).ok().map(|u| u.uid);
            let _ = crate::platform::syscall::sys_close(tmp);
            c
        })
        .unwrap_or(0);
        // Drain probe connection.
        // SAFETY: Argumen null valid untuk `accept4`.
        if let Ok(probe_acc) = unsafe {
            crate::platform::syscall::sys_accept4(srv_fd, core::ptr::null_mut(), core::ptr::null_mut(), crate::platform::syscall::SOCK_CLOEXEC)
        } {
            let _ = crate::platform::syscall::sys_close(probe_acc);
        }
        EXPECT_UID.store(my_uid, core::sync::atomic::Ordering::Release);

        extern "win64" fn server_worker(_arg: *mut u8) -> u32 {
            let sfd = FileDescriptor::from_raw(SRV_FD_RAW.load(core::sync::atomic::Ordering::Acquire));
            for _ in 0..3 {
                // SAFETY: Argumen null valid untuk `accept4`.
                let Ok(conn) = (unsafe {
                    crate::platform::syscall::sys_accept4(
                        sfd,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        crate::platform::syscall::SOCK_CLOEXEC,
                    )
                }) else {
                    break;
                };
                handle_peer_dup_connection(conn, EXPECT_UID.load(core::sync::atomic::Ordering::Acquire));
                let _ = crate::platform::syscall::sys_close(conn);
            }
            0
        }
        let th = crate::win64_api::win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(server_worker),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(th, 0);

        let pushed = match push_handle_to_remote(pid, InheritedHandleKind::FileMapping, dummy_mem, 64, true) {
            Ok(h) => h,
            Err(err) => panic!("push_handle_to_remote failed: {err:?}"),
        };
        assert_ne!(pushed, 0);

        let (kind, pulled_fd, meta) = match pull_handle_from_remote(pid, pushed, true) {
            Ok(v) => v,
            Err(err) => panic!("pull_handle_from_remote failed: {err:?}"),
        };
        assert_eq!(kind, InheritedHandleKind::FileMapping);
        assert_eq!(meta, 64);
        let mut readback = [0u8; 9];
        assert_eq!(crate::platform::syscall::sys_pread64(pulled_fd, &mut readback, 0), Ok(9));
        assert_eq!(&readback, b"peer-data");
        let _ = crate::platform::syscall::sys_close(pulled_fd);

        // Pull kedua pada handle yang sama setelah close_source=true wajib gagal.
        assert!(pull_handle_from_remote(pid, pushed, false).is_err());

        let _ = crate::win64_api::win64_wait_for_single_object(th, 2000);
        let _ = crate::win64_api::win64_close_handle(th);

        // Uji penolakan UID berbeda tanpa panic/leak.
        if let Ok(bad_cli) = crate::platform::syscall::sys_socket(
            crate::platform::syscall::AF_UNIX,
            crate::platform::syscall::SOCK_SEQPACKET | crate::platform::syscall::SOCK_CLOEXEC,
            0,
        ) && crate::ipc_namespace::connect_unix_socket_in_dir(&proc_dir, &sock_file, bad_cli).is_ok()
            && let Ok(bad_acc) =
                // SAFETY: Argumen null valid untuk `accept4`.
                (unsafe {
                    crate::platform::syscall::sys_accept4(
                        srv_fd,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        crate::platform::syscall::SOCK_CLOEXEC,
                    )
                })
        {
            handle_peer_dup_connection(bad_acc, u32::MAX);
            let _ = crate::platform::syscall::sys_close(bad_acc);
            let _ = crate::platform::syscall::sys_close(bad_cli);
        }

        let _ = crate::platform::syscall::sys_close(dummy_mem);
        let _ = crate::platform::syscall::sys_close(srv_fd);
        let _ = crate::ipc_namespace::unlink_in_dir(&proc_dir, &sock_file);
        let mut pipes_dir = root.clone();
        pipes_dir.extend_from_slice(b"/pipes\0");
        let mut shm_dir = root.clone();
        shm_dir.extend_from_slice(b"/shm\0");
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, crate::platform::syscall::AT_REMOVEDIR);
        crate::ipc_namespace::set_active_ipc_root(&prev_root);
    }

    #[test]
    fn ipc_peer_dup_rejects_excess_fds_truncated_payload_and_unknown_opcode() {
        use crate::platform::syscall::{
            AF_UNIX, CMsgHdrLayout, IoVecLayout, MFD_CLOEXEC, MSG_NOSIGNAL, MsgHdrLayout,
            SCM_RIGHTS, SOCK_CLOEXEC, SOCK_SEQPACKET, SOL_SOCKET, sys_accept4, sys_close,
            sys_listen, sys_memfd_create, sys_sendmsg, sys_socket,
        };

        assert_eq!(decode_dup_status_error(i32::MIN), Errno(i32::MAX));
        assert_eq!(decode_dup_status_error(-22), Errno(22));

        let pid = crate::platform::syscall::sys_getpid();
        let mut root = smallvec::SmallVec::<[u8; 128]>::new();
        root.extend_from_slice(b"/tmp/win64_pdup_neg_");
        let mut d = [0u8; 12];
        let mut n = pid;
        let mut p = 0usize;
        if n == 0 {
            d[0] = b'0';
            p = 1;
        } else {
            while n > 0 {
                d[p] = b'0'.saturating_add((n % 10) as u8);
                n /= 10;
                p += 1;
            }
        }
        while p > 0 {
            p -= 1;
            root.push(d[p]);
        }
        let _ = crate::ipc_namespace::ensure_ipc_subdirs(&root);
        let mut proc_dir = root.clone();
        proc_dir.extend_from_slice(b"/proc\0");
        let sock_file = format_proc_socket_filename(pid);
        let _ = crate::ipc_namespace::unlink_in_dir(&proc_dir, &sock_file);
        let Ok(srv) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
            panic!("srv socket failed");
        };
        assert_eq!(crate::ipc_namespace::bind_unix_socket_in_dir(&proc_dir, &sock_file, srv), Ok(()));
        assert_eq!(sys_listen(srv, 4), Ok(()));
        let Ok(cli) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
            panic!("cli socket failed");
        };
        assert_eq!(crate::ipc_namespace::connect_unix_socket_in_dir(&proc_dir, &sock_file, cli), Ok(()));
        // SAFETY: Argumen null valid untuk `accept4`.
        let Ok(acc) = (unsafe { sys_accept4(srv, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC) }) else {
            panic!("accept4 failed");
        };
        let Ok(cred) = crate::platform::syscall::sys_getsockopt_peercred(acc) else {
            panic!("peercred failed");
        };

        // 1. Excess SCM_RIGHTS fds (2 fds in 1 PushHandle) must return Err(EINVAL).
        let Ok(m1) = sys_memfd_create(b"ex1\0", MFD_CLOEXEC) else {
            panic!("m1 failed");
        };
        let Ok(m2) = sys_memfd_create(b"ex2\0", MFD_CLOEXEC) else {
            panic!("m2 failed");
        };
        let payload = [0u8; 32];
        let mut iov = IoVecLayout {
            iov_base: u64::try_from(payload.as_ptr().addr()).unwrap_or(0),
            iov_len: 32,
        };
        #[repr(C, align(8))]
        struct TwoFds {
            hdr: CMsgHdrLayout,
            fds: [i32; 2],
        }
        let mut cmsg = TwoFds {
            hdr: CMsgHdrLayout {
                cmsg_len: 24,
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            },
            fds: [m1.as_raw(), m2.as_raw()],
        };
        let msg = MsgHdrLayout {
            msg_name: 0,
            msg_namelen: 0,
            padding0: 0,
            msg_iov: u64::try_from(core::ptr::from_mut(&mut iov).addr()).unwrap_or(0),
            msg_iovlen: 1,
            msg_control: u64::try_from(core::ptr::from_mut(&mut cmsg).addr()).unwrap_or(0),
            msg_controllen: 24,
            msg_flags: 0,
            padding1: 0,
        };
        // SAFETY: Stack buffers live during sendmsg.
        assert_eq!(unsafe { sys_sendmsg(cli, &msg, MSG_NOSIGNAL) }, Ok(32));
        let mut rx = [0u8; 32];
        assert_eq!(recv_packet_with_optional_fd(acc, &mut rx), Err(Errno::EINVAL));

        // 2. Unknown opcode (99) + truncated payload (<32) handled cleanly.
        let mut bad_req = [0u8; 32];
        bad_req[0] = 99;
        assert_eq!(send_packet_with_optional_fd(cli, &bad_req, Some(m1)), Ok(()));
        handle_peer_dup_connection(acc, cred.uid);
        let mut resp_rx = [0u8; 32];
        let Ok((rn, rfd)) = recv_packet_with_optional_fd(cli, &mut resp_rx) else {
            panic!("expected error response for unknown opcode");
        };
        assert_eq!(rn, 32);
        assert!(rfd.is_none());
        // SAFETY: `resp_rx` is 32 bytes.
        let resp = unsafe { resp_rx.as_ptr().cast::<IpcDupResponse>().read_unaligned() };
        assert_ne!(resp.status, 0);

        assert_eq!(send_packet_with_optional_fd(cli, &[1, 2, 3], None), Ok(()));
        handle_peer_dup_connection(acc, cred.uid);

        let _ = sys_close(m2);
        let _ = sys_close(m1);
        let _ = sys_close(acc);
        let _ = sys_close(cli);
        let _ = sys_close(srv);
        let _ = crate::ipc_namespace::unlink_in_dir(&proc_dir, &sock_file);
        let mut pipes_dir = root.clone();
        pipes_dir.extend_from_slice(b"/pipes\0");
        let mut shm_dir = root.clone();
        shm_dir.extend_from_slice(b"/shm\0");
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, crate::platform::syscall::AT_REMOVEDIR);
    }

    #[test]
    fn connect_peer_proc_socket_waits_for_delayed_listener() {
        extern crate alloc;
        use alloc::boxed::Box;
        use alloc::vec::Vec;
        use core::fmt::Write as _;
        use crate::platform::syscall::{
            AF_UNIX, SOCK_CLOEXEC, SOCK_SEQPACKET, sys_accept4, sys_close, sys_getpid, sys_listen,
            sys_nanosleep, sys_socket,
        };

        struct DelayedCtx {
            proc_dir: Vec<u8>,
            sock_file: smallvec::SmallVec<[u8; 32]>,
        }

        extern "win64" fn delayed_server(param: *mut u8) -> u32 {
            // SAFETY: Ownership `DelayedCtx` ditransfer dari thread utama.
            let ctx = unsafe { Box::from_raw(param.cast::<DelayedCtx>()) };
            let _ = sys_nanosleep(25_000_000);
            if let Ok(srv) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) {
                if crate::ipc_namespace::bind_unix_socket_in_dir(
                    &ctx.proc_dir,
                    &ctx.sock_file,
                    srv,
                )
                .is_ok()
                    && sys_listen(srv, 4).is_ok()
                {
                    // SAFETY: null args permitted by Linux accept4.
                    if let Ok(fd) = unsafe {
                        sys_accept4(srv, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC)
                    } {
                        let _ = sys_close(fd);
                    }
                }
                let _ = sys_close(srv);
            }
            0
        }

        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let pid = sys_getpid();
        let mut root_s = alloc::string::String::new();
        let _ = write!(root_s, "/tmp/w64_peer_wait_{pid}");
        let root = root_s.into_bytes();
        assert_eq!(crate::ipc_namespace::ensure_ipc_subdirs(&root), Ok(()));
        let mut proc_dir = root.clone();
        proc_dir.extend_from_slice(b"/proc\0");
        let sock_file = format_proc_socket_filename(pid);
        let _ = crate::ipc_namespace::unlink_in_dir(&proc_dir, &sock_file);

        let raw_ctx = Box::into_raw(Box::new(DelayedCtx {
            proc_dir: proc_dir.clone(),
            sock_file: sock_file.clone(),
        }));
        let th = crate::win64_api::win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(delayed_server),
            raw_ctx.cast::<u8>(),
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(th, 0);

        let res = super::connect_peer_proc_socket_in_dir(&proc_dir, pid, 500);
        if let Ok(fd) = &res {
            let _ = sys_close(*fd);
        }
        let _ = crate::win64_api::win64_wait_for_single_object(th, 2000);
        let _ = crate::win64_api::win64_close_handle(th);

        let _ = crate::ipc_namespace::unlink_in_dir(&proc_dir, &sock_file);
        let mut pipes_dir = root.clone();
        pipes_dir.extend_from_slice(b"/pipes\0");
        let mut shm_dir = root.clone();
        shm_dir.extend_from_slice(b"/shm\0");
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, crate::platform::syscall::AT_REMOVEDIR);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, crate::platform::syscall::AT_REMOVEDIR);

        assert!(
            res.is_ok(),
            "connect_peer_proc_socket must wait for delayed child peer socket: {res:?}"
        );
    }
}
