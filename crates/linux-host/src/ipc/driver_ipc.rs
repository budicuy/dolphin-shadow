// Copyright (c) budicuy by dolphin developer 2026
//! Transport IRP lintas-proses berbasis `AF_UNIX` `SOCK_STREAM` untuk host driver `.sys` mode pengguna.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use smallvec::SmallVec;

use crate::ipc::namespace::{
    active_ipc_root, bind_unix_socket_in_dir, connect_unix_socket_in_dir, ensure_ipc_subdirs,
    format_driver_ready_filename, format_driver_sock_filename, unlink_in_dir,
};
use crate::platform::syscall::{
    AF_UNIX, Errno, FileDescriptor, MSG_NOSIGNAL, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, POLLIN,
    PollFdLayout, SOCK_CLOEXEC, SOCK_STREAM, sys_accept4, sys_clock_gettime_monotonic_ns, sys_close,
    sys_getpid, sys_kill, sys_listen, sys_nanosleep, sys_openat, sys_poll, sys_read, sys_recvfrom,
    sys_sendto, sys_socket, sys_write,
};

pub const IRP_MJ_CREATE: u32 = 0;
pub const IRP_MJ_CLOSE: u32 = 2;
pub const IRP_MJ_DEVICE_CONTROL: u32 = 14;
pub const IRP_MJ_CLEANUP: u32 = 18;

const MAX_IRP_PAYLOAD: usize = 16 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DriverIrpRequestHeader {
    pub major_function: u32,
    pub ioctl_code: u32,
    pub in_len: u32,
    pub out_len: u32,
    pub file_key: u64,
    pub client_tid: u32,
    pub _pad: u32,
}

const _: () = assert!(core::mem::size_of::<DriverIrpRequestHeader>() == 32);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DriverIrpResponseHeader {
    pub ntstatus: u32,
    pub out_data_len: u32,
    pub information: u64,
}

const _: () = assert!(core::mem::size_of::<DriverIrpResponseHeader>() == 16);

fn dev_dir_nul() -> Option<SmallVec<[u8; 256]>> {
    let root = active_ipc_root();
    if root.is_empty() {
        return None;
    }
    let _ = ensure_ipc_subdirs(&root);
    let mut dir = SmallVec::<[u8; 256]>::new();
    dir.extend_from_slice(&root);
    dir.extend_from_slice(b"/dev\0");
    Some(dir)
}

fn write_all_sock(fd: FileDescriptor, mut data: &[u8]) -> Result<(), Errno> {
    while !data.is_empty() {
        // SAFETY: `data` valid sepanjang `data.len()`.
        let n = unsafe { sys_sendto(fd, data.as_ptr(), data.len(), MSG_NOSIGNAL, core::ptr::null(), 0) };
        match n {
            Ok(0) => return Err(Errno::EPIPE),
            Ok(written) => data = &data[written..],
            Err(Errno::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn read_exact_sock(fd: FileDescriptor, mut out: &mut [u8]) -> Result<(), Errno> {
    while !out.is_empty() {
        // SAFETY: `out` writable sepanjang `out.len()`.
        let n = unsafe {
            sys_recvfrom(
                fd,
                out.as_mut_ptr(),
                out.len(),
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        match n {
            Ok(0) => return Err(Errno::ECONNRESET),
            Ok(got) => out = &mut out[got..],
            Err(Errno::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// has_live_driver_socket - Memeriksa apakah socket driver hidup dapat dihubungi.
pub fn has_live_driver_socket(dev_name: &str) -> bool {
    let Some(dir) = dev_dir_nul() else {
        return false;
    };
    let sock_file = format_driver_sock_filename(dev_name);
    let Ok(fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
        return false;
    };
    let ok = connect_unix_socket_in_dir(&dir, &sock_file, fd).is_ok();
    let _ = sys_close(fd);
    ok
}

/// send_driver_irp - Mengirim permintaan IRP ke host driver `.sys` dan menerima hasil balasan.
pub fn send_driver_irp(
    dev_name: &str,
    major_function: u32,
    ioctl_code: u32,
    file_key: u64,
    in_data: &[u8],
    out_buf: &mut [u8],
) -> Option<(u32, u64)> {
    let dir = dev_dir_nul()?;
    let sock_file = format_driver_sock_filename(dev_name);
    let fd = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0).ok()?;
    if connect_unix_socket_in_dir(&dir, &sock_file, fd).is_err() {
        let _ = sys_close(fd);
        return None;
    }
    let in_len = u32::try_from(in_data.len().min(MAX_IRP_PAYLOAD)).unwrap_or(0);
    let out_len = u32::try_from(out_buf.len().min(MAX_IRP_PAYLOAD)).unwrap_or(0);
    let client_tid = {
        let t = crate::runtime::thread::ThreadContext::fast_current_tid();
        if t != 0 { t } else { crate::platform::syscall::sys_gettid() }
    };
    let req = DriverIrpRequestHeader {
        major_function,
        ioctl_code,
        in_len,
        out_len,
        file_key,
        client_tid,
        _pad: 0,
    };
    let mut req_bytes = [0u8; 32];
    req_bytes[0..4].copy_from_slice(&req.major_function.to_le_bytes());
    req_bytes[4..8].copy_from_slice(&req.ioctl_code.to_le_bytes());
    req_bytes[8..12].copy_from_slice(&req.in_len.to_le_bytes());
    req_bytes[12..16].copy_from_slice(&req.out_len.to_le_bytes());
    req_bytes[16..24].copy_from_slice(&req.file_key.to_le_bytes());
    req_bytes[24..28].copy_from_slice(&req.client_tid.to_le_bytes());
    req_bytes[28..32].copy_from_slice(&req._pad.to_le_bytes());

    let res = (|| -> Option<(u32, u64)> {
        write_all_sock(fd, &req_bytes).ok()?;
        if in_len > 0 {
            let n = usize::try_from(in_len).unwrap_or(0);
            write_all_sock(fd, &in_data[..n]).ok()?;
        }
        let mut resp_bytes = [0u8; 16];
        read_exact_sock(fd, &mut resp_bytes).ok()?;
        let ntstatus = u32::from_le_bytes([resp_bytes[0], resp_bytes[1], resp_bytes[2], resp_bytes[3]]);
        let out_data_len =
            u32::from_le_bytes([resp_bytes[4], resp_bytes[5], resp_bytes[6], resp_bytes[7]]);
        let information = u64::from_le_bytes([
            resp_bytes[8],
            resp_bytes[9],
            resp_bytes[10],
            resp_bytes[11],
            resp_bytes[12],
            resp_bytes[13],
            resp_bytes[14],
            resp_bytes[15],
        ]);
        let to_read = usize::try_from(out_data_len).unwrap_or(0).min(out_buf.len());
        if to_read > 0 {
            read_exact_sock(fd, &mut out_buf[..to_read]).ok()?;
        }
        Some((ntstatus, information))
    })();
    let _ = sys_close(fd);
    res
}

/// signal_driver_ready - Menulis penanda kesiapan service driver beserta PID host.
pub fn signal_driver_ready(svc_name: &str) {
    let Some(dir) = dev_dir_nul() else {
        return;
    };
    let file = format_driver_ready_filename(svc_name);
    let mut full = SmallVec::<[u8; 256]>::new();
    let dir_s = dir.strip_suffix(&[0]).unwrap_or(&dir);
    full.extend_from_slice(dir_s);
    full.push(b'/');
    full.extend_from_slice(&file);
    if let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &full,
        O_RDWR | O_CREAT | O_CLOEXEC,
        0o600,
    ) {
        let pid_bytes = sys_getpid().to_le_bytes();
        let _ = sys_write(fd, &pid_bytes);
        let _ = sys_close(fd);
    }
}

/// clear_driver_ready - Menghapus penanda kesiapan service driver sebelum spawn atau saat keluar.
pub fn clear_driver_ready(svc_name: &str) {
    let Some(dir) = dev_dir_nul() else {
        return;
    };
    let file = format_driver_ready_filename(svc_name);
    let _ = unlink_in_dir(&dir, &file);
}

/// wait_for_driver_ready - Menunggu host driver menyelesaikan `DriverEntry` hingga `timeout_ms`.
pub fn wait_for_driver_ready(svc_name: &str, child_pid: u32, timeout_ms: u32) -> bool {
    let Some(dir) = dev_dir_nul() else {
        return false;
    };
    let file = format_driver_ready_filename(svc_name);
    let mut full = SmallVec::<[u8; 256]>::new();
    let dir_s = dir.strip_suffix(&[0]).unwrap_or(&dir);
    full.extend_from_slice(dir_s);
    full.push(b'/');
    full.extend_from_slice(&file);
    let start_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    let budget_ns = u64::from(timeout_ms).saturating_mul(1_000_000);
    loop {
        if let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, &full, O_RDONLY | O_CLOEXEC, 0) {
            let mut pid_buf = [0u8; 4];
            let n = sys_read(fd, &mut pid_buf).unwrap_or(0);
            let _ = sys_close(fd);
            if n >= 4 {
                let ready_pid = u32::from_le_bytes(pid_buf);
                if ready_pid == child_pid || has_live_driver_socket(svc_name) {
                    return true;
                }
            }
        }
        if let Ok(raw_pid) = i32::try_from(child_pid)
            && raw_pid > 0
            && sys_kill(raw_pid, 0) == Err(Errno::ESRCH)
        {
            return false;
        }
        let now_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
        if now_ns.saturating_sub(start_ns) >= budget_ns {
            return false;
        }
        let _ = sys_nanosleep(10_000_000);
    }
}

/// bind_driver_socket - Mengikat dan mulai mendengarkan socket `AF_UNIX` untuk satu perangkat driver.
pub fn bind_driver_socket(dev_name: &str) -> Result<FileDescriptor, Errno> {
    let dir = dev_dir_nul().ok_or(Errno::ENOENT)?;
    let sock_file = format_driver_sock_filename(dev_name);
    let _ = unlink_in_dir(&dir, &sock_file);
    let fd = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)?;
    if let Err(err) = bind_unix_socket_in_dir(&dir, &sock_file, fd) {
        let _ = sys_close(fd);
        return Err(err);
    }
    if let Err(err) = sys_listen(fd, 32) {
        let _ = sys_close(fd);
        let _ = unlink_in_dir(&dir, &sock_file);
        return Err(err);
    }
    Ok(fd)
}

/// unlink_driver_socket - Menghapus berkas socket driver saat host driver berhenti.
pub fn unlink_driver_socket(dev_name: &str) {
    if let Some(dir) = dev_dir_nul() {
        let sock_file = format_driver_sock_filename(dev_name);
        let _ = unlink_in_dir(&dir, &sock_file);
    }
}

/// has_live_session_client - Memeriksa apakah masih ada proses mode pengguna hidup di `<ipc_root>/proc/`.
fn has_live_session_client(self_pid: u32) -> bool {
    let root = active_ipc_root();
    if root.is_empty() {
        return false;
    }
    crate::ipc::process_registry::list_live_processes(&root)
        .iter()
        .any(|rec| {
            rec.pid != self_pid
                && !rec
                    .exe_basename_str()
                    .to_ascii_lowercase()
                    .ends_with(".sys")
        })
}

/// serve_driver_sockets_until_owner_exits - Melayani IRP dari semua socket driver hingga sesi berakhir.
pub fn serve_driver_sockets_until_owner_exits<L, F>(
    mut get_listeners: L,
    watch_pid: Option<u32>,
    mut dispatch: F,
) where
    L: FnMut() -> Vec<(FileDescriptor, usize)>,
    F: FnMut(usize, u32, u32, u64, u32, &[u8], u32) -> (u32, u64, Vec<u8>),
{
    let self_pid = sys_getpid();
    let mut pfds = Vec::new();
    loop {
        if let Some(wpid) = watch_pid
            && let Ok(raw) = i32::try_from(wpid)
            && raw > 0
            && sys_kill(raw, 0) == Err(Errno::ESRCH)
            && !has_live_session_client(self_pid)
        {
            break;
        }
        let listeners = get_listeners();
        if listeners.is_empty() {
            let _ = sys_nanosleep(50_000_000);
            continue;
        }
        pfds.clear();
        for &(fd, _) in &listeners {
            pfds.push(PollFdLayout {
                fd: fd.as_raw(),
                events: POLLIN,
                revents: 0,
            });
        }
        let ready = match sys_poll(&mut pfds, 500) {
            Ok(n) => n,
            Err(Errno::EINTR) => continue,
            Err(_) => break,
        };
        if ready == 0 {
            continue;
        }
        for (idx, p) in pfds.iter().enumerate() {
            if (p.revents & POLLIN) == 0 {
                continue;
            }
            let (listener_fd, dev_ptr) = listeners[idx];
            // SAFETY: argumen addr null sah untuk `accept4`.
            let Ok(client_fd) = (unsafe {
                sys_accept4(
                    listener_fd,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    SOCK_CLOEXEC,
                )
            }) else {
                continue;
            };
            let mut req_bytes = [0u8; 32];
            if read_exact_sock(client_fd, &mut req_bytes).is_ok() {
                let major_function =
                    u32::from_le_bytes([req_bytes[0], req_bytes[1], req_bytes[2], req_bytes[3]]);
                let ioctl_code =
                    u32::from_le_bytes([req_bytes[4], req_bytes[5], req_bytes[6], req_bytes[7]]);
                let in_len =
                    u32::from_le_bytes([req_bytes[8], req_bytes[9], req_bytes[10], req_bytes[11]]);
                let out_len =
                    u32::from_le_bytes([req_bytes[12], req_bytes[13], req_bytes[14], req_bytes[15]]);
                let file_key = u64::from_le_bytes([
                    req_bytes[16],
                    req_bytes[17],
                    req_bytes[18],
                    req_bytes[19],
                    req_bytes[20],
                    req_bytes[21],
                    req_bytes[22],
                    req_bytes[23],
                ]);
                let client_tid = u32::from_le_bytes([
                    req_bytes[24],
                    req_bytes[25],
                    req_bytes[26],
                    req_bytes[27],
                ]);
                let in_sz = usize::try_from(in_len).unwrap_or(0).min(MAX_IRP_PAYLOAD);
                let mut in_buf = vec![0u8; in_sz];
                if in_sz == 0 || read_exact_sock(client_fd, &mut in_buf).is_ok() {
                    let (ntstatus, info, out_data) = dispatch(
                        dev_ptr,
                        major_function,
                        ioctl_code,
                        file_key,
                        client_tid,
                        &in_buf,
                        out_len.min(u32::try_from(MAX_IRP_PAYLOAD).unwrap_or(u32::MAX)),
                    );
                    let out_data_len =
                        u32::try_from(out_data.len().min(usize::try_from(out_len).unwrap_or(0)))
                            .unwrap_or(0);
                    let mut resp_bytes = [0u8; 16];
                    resp_bytes[0..4].copy_from_slice(&ntstatus.to_le_bytes());
                    resp_bytes[4..8].copy_from_slice(&out_data_len.to_le_bytes());
                    resp_bytes[8..16].copy_from_slice(&info.to_le_bytes());
                    if write_all_sock(client_fd, &resp_bytes).is_ok() && out_data_len > 0 {
                        let n = usize::try_from(out_data_len).unwrap_or(0);
                        let _ = write_all_sock(client_fd, &out_data[..n]);
                    }
                }
            }
            let _ = sys_close(client_fd);
        }
    }
}
