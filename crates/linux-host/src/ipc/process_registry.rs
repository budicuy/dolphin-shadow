// Copyright (c) budicuy by dolphin developer 2026
//! Registri proses hidup lintas-proses di `<ipc_root>/proc/<pid>.meta` berbasis validasi `kill(pid, 0)`.

extern crate alloc;

use alloc::vec::Vec;
use smallvec::SmallVec;

use crate::HostError;
use crate::ipc::namespace::ensure_ipc_subdirs;
use crate::platform::syscall::{
    Errno, FileDescriptor, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_RDONLY, O_TRUNC, O_WRONLY, sys_close,
    sys_getdents64, sys_kill, sys_openat, sys_read, sys_renameat, sys_unlinkat, sys_write,
};

const META_MAGIC: &[u8; 4] = b"W64P";
const META_HEADER_LEN: usize = 24;

/// ProcessMetaRecord - Metadata satu proses Windows aktif dalam namespace IPC bersama.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessMetaRecord {
    /// PID Linux/Win32 proses.
    pub pid: u32,
    /// PID Linux/Win32 proses induk (`0` bila root).
    pub ppid: u32,
    /// ID sesi Windows (`1`).
    pub session_id: u32,
    /// Waktu pembuatan proses (satuan 100ns sejak epoch FILETIME).
    pub creation_time_100ns: u64,
    /// Path DOS Windows executable proses (mis. `C:\windows\system32\steam.exe`).
    pub windows_image_path: SmallVec<[u8; 256]>,
}

impl ProcessMetaRecord {
    /// exe_basename_str - Mengembalikan nama file dasar executable tanpa path direktori.
    pub fn exe_basename_str(&self) -> &str {
        let s = core::str::from_utf8(&self.windows_image_path).unwrap_or("app.exe");
        match s.rfind(['\\', '/']) {
            Some(pos) => s.get(pos + 1..).unwrap_or(s),
            None => s,
        }
    }
}

fn push_u32_dec(out: &mut SmallVec<[u8; 256]>, mut val: u32) {
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    if val == 0 {
        out.push(b'0');
        return;
    }
    while val > 0 && n < digits.len() {
        digits[n] = b'0' + u8::try_from(val % 10).unwrap_or(0);
        val /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(digits[n]);
    }
}

fn build_meta_path_nul(ipc_root: &[u8], pid: u32) -> SmallVec<[u8; 256]> {
    let clean = ipc_root.strip_suffix(&[0]).unwrap_or(ipc_root);
    let clean = clean.strip_suffix(b"/").unwrap_or(clean);
    let mut p = SmallVec::<[u8; 256]>::new();
    p.extend_from_slice(clean);
    p.extend_from_slice(b"/proc/");
    push_u32_dec(&mut p, pid);
    p.extend_from_slice(b".meta\0");
    p
}

fn encode_record(record: &ProcessMetaRecord) -> SmallVec<[u8; 256]> {
    let mut buf = SmallVec::<[u8; 256]>::new();
    buf.extend_from_slice(META_MAGIC);
    buf.extend_from_slice(&record.pid.to_le_bytes());
    buf.extend_from_slice(&record.ppid.to_le_bytes());
    buf.extend_from_slice(&record.session_id.to_le_bytes());
    buf.extend_from_slice(&record.creation_time_100ns.to_le_bytes());
    buf.extend_from_slice(&record.windows_image_path);
    buf
}

fn decode_record(bytes: &[u8]) -> Option<ProcessMetaRecord> {
    if bytes.len() < META_HEADER_LEN || &bytes[..4] != META_MAGIC {
        return None;
    }
    let pid = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let ppid = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let session_id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let creation_time_100ns = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let mut path = SmallVec::<[u8; 256]>::new();
    path.extend_from_slice(&bytes[META_HEADER_LEN..]);
    Some(ProcessMetaRecord {
        pid,
        ppid,
        session_id,
        creation_time_100ns,
        windows_image_path: path,
    })
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    matches!(sys_kill(pid_i32, 0), Ok(()) | Err(Errno::EPERM))
}

/// register_current_process - Menulis atomik record proses aktif ke `<ipc_root>/proc/<pid>.meta`.
pub fn register_current_process(
    ipc_root: &[u8],
    record: &ProcessMetaRecord,
) -> Result<(), HostError> {
    let clean = ipc_root.strip_suffix(&[0]).unwrap_or(ipc_root);
    if clean.is_empty() {
        return Ok(());
    }
    ensure_ipc_subdirs(clean).map_err(HostError::SyscallFailed)?;
    let dst_nul = build_meta_path_nul(clean, record.pid);
    let mut tmp_nul = SmallVec::<[u8; 256]>::new();
    tmp_nul.extend_from_slice(dst_nul.strip_suffix(&[0]).unwrap_or(&dst_nul));
    tmp_nul.extend_from_slice(b".tmp\0");

    let payload = encode_record(record);
    let fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        &tmp_nul,
        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
        0o644,
    )
    .map_err(HostError::SyscallFailed)?;
    let mut written = 0usize;
    while written < payload.len() {
        match sys_write(fd, &payload[written..]) {
            Ok(0) => {
                let _ = sys_close(fd);
                let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &tmp_nul, 0);
                return Err(HostError::IoError("short write in process registry"));
            }
            Ok(n) => written += n,
            Err(err) => {
                let _ = sys_close(fd);
                let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &tmp_nul, 0);
                return Err(HostError::SyscallFailed(err));
            }
        }
    }
    let _ = sys_close(fd);
    sys_renameat(
        FileDescriptor::AT_FDCWD,
        &tmp_nul,
        FileDescriptor::AT_FDCWD,
        &dst_nul,
    )
    .map_err(HostError::SyscallFailed)
}

/// unregister_current_process - Menghapus file metadata `<ipc_root>/proc/<pid>.meta` saat keluar.
pub fn unregister_current_process(ipc_root: &[u8], pid: u32) {
    let clean = ipc_root.strip_suffix(&[0]).unwrap_or(ipc_root);
    if clean.is_empty() || pid == 0 {
        return;
    }
    let dst_nul = build_meta_path_nul(clean, pid);
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &dst_nul, 0);
}

fn read_meta_file(path_nul: &[u8]) -> Option<ProcessMetaRecord> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut buf = [0u8; 512];
    let n = sys_read(fd, &mut buf).ok()?;
    let _ = sys_close(fd);
    decode_record(&buf[..n])
}

/// lookup_live_process - Mencari metadata proses hidup berdasarkan `pid` di `<ipc_root>/proc/`.
pub fn lookup_live_process(ipc_root: &[u8], pid: u32) -> Option<ProcessMetaRecord> {
    let clean = ipc_root.strip_suffix(&[0]).unwrap_or(ipc_root);
    if clean.is_empty() || !is_pid_alive(pid) {
        return None;
    }
    let path_nul = build_meta_path_nul(clean, pid);
    read_meta_file(&path_nul)
}

/// list_live_processes - Memindai `<ipc_root>/proc/*.meta` dan menyaring PID yang sudah mati.
pub fn list_live_processes(ipc_root: &[u8]) -> Vec<ProcessMetaRecord> {
    let clean = ipc_root.strip_suffix(&[0]).unwrap_or(ipc_root);
    let mut out = Vec::new();
    if clean.is_empty() {
        return out;
    }
    let mut dir_nul = SmallVec::<[u8; 256]>::new();
    dir_nul.extend_from_slice(clean.strip_suffix(b"/").unwrap_or(clean));
    dir_nul.extend_from_slice(b"/proc\0");
    let Ok(dir_fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &dir_nul,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        0,
    ) else {
        return out;
    };

    let mut dent_buf = [0u8; 2048];
    while let Ok(n) = sys_getdents64(dir_fd, &mut dent_buf) {
        if n == 0 {
            break;
        }
        let mut pos = 0usize;
        while pos + 19 <= n {
            let reclen = usize::from(u16::from_le_bytes([dent_buf[pos + 16], dent_buf[pos + 17]]));
            if reclen == 0 || pos + reclen > n {
                break;
            }
            let name_bytes = &dent_buf[pos + 19..pos + reclen];
            let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
            let name = &name_bytes[..name_len];
            pos += reclen;
            if let Some(stem) = name.strip_suffix(b".meta")
                && let Ok(stem_str) = core::str::from_utf8(stem)
                && let Ok(pid) = stem_str.parse::<u32>()
                && is_pid_alive(pid)
            {
                let path_nul = build_meta_path_nul(clean, pid);
                if let Some(rec) = read_meta_file(&path_nul) {
                    out.push(rec);
                }
            }
        }
    }
    let _ = sys_close(dir_fd);
    out
}

/// ProcessRegistryGuard - Guard RAII yang menghapus file `.meta` proses saat keluar.
pub struct ProcessRegistryGuard {
    ipc_root: SmallVec<[u8; 256]>,
    pid: u32,
}

impl ProcessRegistryGuard {
    /// register - Mendaftarkan proses aktif ke `<ipc_root>/proc/<pid>.meta`.
    pub fn register(ipc_root: &[u8], record: &ProcessMetaRecord) -> Self {
        let mut root = SmallVec::<[u8; 256]>::new();
        root.extend_from_slice(ipc_root.strip_suffix(&[0]).unwrap_or(ipc_root));
        if !root.is_empty() {
            let _ = register_current_process(&root, record);
        }
        Self {
            ipc_root: root,
            pid: record.pid,
        }
    }
}

impl Drop for ProcessRegistryGuard {
    fn drop(&mut self) {
        if !self.ipc_root.is_empty() {
            unregister_current_process(&self.ipc_root, self.pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::syscall::sys_getpid;

    #[test]
    fn process_registry_roundtrip_records_real_parent_pid_and_dos_image_path() {
        let my_pid = sys_getpid();
        let mut root = SmallVec::<[u8; 256]>::new();
        root.extend_from_slice(b"/tmp/win64_procreg_test_");
        push_u32_dec(&mut root, my_pid);
        let mut win_path = SmallVec::<[u8; 256]>::new();
        win_path.extend_from_slice(br"C:\windows\system32\steam.exe");
        let live_rec = ProcessMetaRecord {
            pid: my_pid,
            ppid: 12345,
            session_id: 1,
            creation_time_100ns: 100,
            windows_image_path: win_path.clone(),
        };
        assert_eq!(register_current_process(&root, &live_rec), Ok(()));

        let dead_rec = ProcessMetaRecord {
            pid: 999_999_999,
            ppid: 1,
            session_id: 1,
            creation_time_100ns: 50,
            windows_image_path: win_path.clone(),
        };
        assert_eq!(register_current_process(&root, &dead_rec), Ok(()));

        let list = list_live_processes(&root);
        assert!(list.iter().any(|r| r.pid == my_pid && r.ppid == 12345));
        assert!(!list.iter().any(|r| r.pid == 999_999_999));

        let found = lookup_live_process(&root, my_pid);
        assert_eq!(
            found.as_ref().map(|r| r.windows_image_path.as_slice()),
            Some(br"C:\windows\system32\steam.exe".as_slice())
        );
        assert!(lookup_live_process(&root, 999_999_999).is_none());

        unregister_current_process(&root, my_pid);
        unregister_current_process(&root, 999_999_999);
        assert!(lookup_live_process(&root, my_pid).is_none());
    }
}
