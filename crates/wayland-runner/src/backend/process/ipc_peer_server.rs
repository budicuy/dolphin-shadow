// Copyright (c) budicuy by dolphin developer 2026
//! Listener socket kontrol peer-to-peer `<ipc>/proc/<pid>.sock` untuk `DuplicateHandle` lintas-proses.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use linux_host::FileDescriptor;
use linux_host::ipc::handle_passing::{format_proc_socket_filename, handle_peer_dup_connection};
use linux_host::ipc::namespace::{
    bind_unix_socket_in_dir, ensure_ipc_subdirs, stat_inode_in_dir, unlink_if_inode_matches,
    unlink_in_dir,
};
use linux_host::platform::syscall::{
    AF_UNIX, EFD_CLOEXEC, EFD_NONBLOCK, POLLERR, POLLHUP, POLLIN, PollFdLayout, SOCK_CLOEXEC,
    SOCK_SEQPACKET, sys_accept4, sys_close, sys_eventfd2, sys_listen, sys_poll, sys_socket,
    sys_write,
};

fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid` adalah fungsi glibc bebas argumen yang selalu aman dipanggil.
    unsafe { geteuid() }
}

/// PeerServerGuard - Guard RAII untuk thread listener `<ipc>/proc/<pid>.sock`.
pub struct PeerServerGuard {
    stop_flag: Arc<AtomicBool>,
    stop_eventfd: FileDescriptor,
    join_handle: Option<JoinHandle<()>>,
    proc_dir_nul: Vec<u8>,
    sock_file_nul: Vec<u8>,
    listener_ino: Option<u64>,
}

struct ExitPeerSocket {
    proc_dir: Vec<u8>,
    sock_file: Vec<u8>,
    inode: u64,
}

static EXIT_PEER_SOCKET: std::sync::Mutex<Option<ExitPeerSocket>> = std::sync::Mutex::new(None);

/// cleanup_peer_socket_on_exit - Menghapus socket kontrol peer `<pid>.sock` saat `ExitProcess`.
pub fn cleanup_peer_socket_on_exit() {
    if let Ok(mut guard) = EXIT_PEER_SOCKET.lock()
        && let Some(entry) = guard.take()
    {
        let _ = unlink_if_inode_matches(&entry.proc_dir, &entry.sock_file, entry.inode);
    }
}

impl PeerServerGuard {
    /// start - Membuka socket kontrol peer di `<ipc_root>/proc/<pid>.sock` dan memulai thread listener.
    pub fn start(ipc_root: &str, pid: u32) -> Result<Self, String> {
        ensure_ipc_subdirs(ipc_root.as_bytes())
            .map_err(|err| format!("ensure_ipc_subdirs failed: {err:?}"))?;
        let mut proc_dir_nul = Vec::with_capacity(ipc_root.len() + 7);
        proc_dir_nul.extend_from_slice(ipc_root.trim_end_matches('/').as_bytes());
        proc_dir_nul.extend_from_slice(b"/proc\0");
        let sock_file_sv = format_proc_socket_filename(pid);
        let sock_file_nul: Vec<u8> = sock_file_sv.as_slice().to_vec();
        let _ = unlink_in_dir(&proc_dir_nul, &sock_file_nul);

        let listener_fd = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)
            .map_err(|err| format!("peer socket failed: {err:?}"))?;
        if let Err(err) = bind_unix_socket_in_dir(&proc_dir_nul, &sock_file_nul, listener_fd) {
            let _ = sys_close(listener_fd);
            return Err(format!("peer bind failed: {err:?}"));
        }
        if let Err(err) = sys_listen(listener_fd, 16) {
            let _ = sys_close(listener_fd);
            let _ = unlink_in_dir(&proc_dir_nul, &sock_file_nul);
            return Err(format!("peer listen failed: {err:?}"));
        }
        let listener_ino = stat_inode_in_dir(&proc_dir_nul, &sock_file_nul);
        let stop_eventfd = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC).map_err(|err| {
            let _ = sys_close(listener_fd);
            let _ = unlink_in_dir(&proc_dir_nul, &sock_file_nul);
            format!("peer stop eventfd failed: {err:?}")
        })?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_flag_worker = Arc::clone(&stop_flag);
        let expected_uid = current_euid();
        let lfd_raw = listener_fd.as_raw();
        let efd_raw = stop_eventfd.as_raw();

        let join_handle = std::thread::spawn(move || {
            let lfd = FileDescriptor::from_raw(lfd_raw);
            let efd = FileDescriptor::from_raw(efd_raw);
            loop {
                if stop_flag_worker.load(Ordering::Acquire) {
                    break;
                }
                let mut fds = [
                    PollFdLayout {
                        fd: lfd.as_raw(),
                        events: POLLIN,
                        revents: 0,
                    },
                    PollFdLayout {
                        fd: efd.as_raw(),
                        events: POLLIN,
                        revents: 0,
                    },
                ];
                if sys_poll(&mut fds, -1).is_err() {
                    continue;
                }
                if (fds[1].revents & (POLLIN | POLLERR | POLLHUP)) != 0
                    || stop_flag_worker.load(Ordering::Acquire)
                {
                    break;
                }
                if (fds[0].revents & POLLIN) != 0 {
                    // SAFETY: Argumen null diizinkan oleh `accept4` Linux.
                    if let Ok(conn) = unsafe {
                        sys_accept4(lfd, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC)
                    } {
                        handle_peer_dup_connection(conn, expected_uid);
                        let _ = sys_close(conn);
                    }
                }
            }
            let _ = sys_close(lfd);
        });

        if let Some(ino) = listener_ino
            && let Ok(mut guard) = EXIT_PEER_SOCKET.lock()
        {
            *guard = Some(ExitPeerSocket {
                proc_dir: proc_dir_nul.clone(),
                sock_file: sock_file_nul.clone(),
                inode: ino,
            });
        }

        Ok(Self {
            stop_flag,
            stop_eventfd,
            join_handle: Some(join_handle),
            proc_dir_nul,
            sock_file_nul,
            listener_ino,
        })
    }
}

impl Drop for PeerServerGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = sys_write(self.stop_eventfd, &1u64.to_ne_bytes());
        if let Some(jh) = self.join_handle.take() {
            let _ = jh.join();
        }
        let _ = sys_close(self.stop_eventfd);
        if let Some(ino) = self.listener_ino {
            if let Ok(mut guard) = EXIT_PEER_SOCKET.lock()
                && guard.as_ref().is_some_and(|entry| {
                    entry.inode == ino
                        && entry.proc_dir == self.proc_dir_nul
                        && entry.sock_file == self.sock_file_nul
                })
            {
                *guard = None;
            }
            let _ = unlink_if_inode_matches(&self.proc_dir_nul, &self.sock_file_nul, ino);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PeerServerGuard;

    #[test]
    fn ipc_peer_server_starts_accepts_lifecycle_and_cleans_socket() {
        let pid = std::process::id();
        let root = format!("/tmp/win64_peer_srv_test_{pid}");
        let _ = std::fs::remove_dir_all(&root);
        let guard = match PeerServerGuard::start(&root, pid) {
            Ok(g) => g,
            Err(err) => panic!("PeerServerGuard::start failed: {err}"),
        };
        let sock_path = format!("{root}/proc/{pid}.sock");
        assert!(std::path::Path::new(&sock_path).exists());
        drop(guard);
        assert!(!std::path::Path::new(&sock_path).exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
