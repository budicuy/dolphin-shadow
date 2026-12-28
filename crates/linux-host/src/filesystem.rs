// Copyright (c) budicuy by dolphin developer 2026
//! Resolver filesystem prefix Linux case-insensitive (`C:\...` -> `<prefix>/...`).

use smallvec::SmallVec;
use windows_runtime::nt_types::{FileAccessMode, FileCreationDisposition};
use windows_runtime::path::translate_windows_path;

use crate::HostError;
use crate::syscall::{
    Errno, FileDescriptor, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY, sys_close, sys_getdents64, sys_mkdirat, sys_openat,
};

const DIRENT_HEADER_MIN_SIZE: usize = 19;

fn push_segment(base: &mut SmallVec<[u8; 256]>, segment: &[u8]) {
    if !base.ends_with(b"/") {
        base.push(b'/');
    }
    base.extend_from_slice(segment);
}

fn push_nul(path: &SmallVec<[u8; 256]>) -> SmallVec<[u8; 256]> {
    let mut nul = path.clone();
    if nul.last() != Some(&0) {
        nul.push(0);
    }
    nul
}

fn ascii_eq_ignore_case(left: &[u8], right: &[u8]) -> bool {
    left.eq_ignore_ascii_case(right)
}

/// match_child_case_insensitive - Mencari nama entri di `dir_path` yang cocok secara case-insensitive.
///
/// # Parameters
/// - `dir_path`: Path direktori Linux tanpa `\0` akhir.
/// - `target_name`: Nama segmen target.
///
/// # Returns
/// `Some(SmallVec<[u8; 64]>)` nama aktual pada disk bila ditemukan.
///
/// # Context
/// Membaca entri dengan `sys_getdents64` dan selalu menutup fd direktori sebelum kembali.
fn match_child_case_insensitive(dir_path: &[u8], target_name: &[u8]) -> Option<SmallVec<[u8; 64]>> {
    let mut dir_nul = SmallVec::<[u8; 256]>::new();
    dir_nul.extend_from_slice(dir_path);
    if dir_nul.is_empty() {
        dir_nul.push(b'.');
    }
    dir_nul.push(0);

    let dir_fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        &dir_nul,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        0,
    )
    .ok()?;

    let mut buffer = [0u8; 4096];
    let mut matched = None;
    while let Ok(read_bytes) = sys_getdents64(dir_fd, &mut buffer) {
        if read_bytes == 0 {
            break;
        }
        let mut cursor = 0usize;
        while cursor + DIRENT_HEADER_MIN_SIZE <= read_bytes {
            let reclen_bytes = [buffer[cursor + 16], buffer[cursor + 17]];
            let reclen = usize::from(u16::from_le_bytes(reclen_bytes));
            if reclen < DIRENT_HEADER_MIN_SIZE || cursor + reclen > read_bytes {
                break;
            }
            let name_start = cursor + DIRENT_HEADER_MIN_SIZE;
            let name_area = &buffer[name_start..cursor + reclen];
            let name_len = name_area
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(name_area.len());
            let entry_name = &name_area[..name_len];
            if ascii_eq_ignore_case(entry_name, target_name) {
                let mut found = SmallVec::<[u8; 64]>::new();
                found.extend_from_slice(entry_name);
                matched = Some(found);
                break;
            }
            cursor += reclen;
        }
        if matched.is_some() {
            break;
        }
    }

    let _ = sys_close(dir_fd);
    matched
}

/// HostFilesystem - Penerjemah path Windows ke filesystem Linux di bawah satu root prefix.
#[derive(Clone, Debug)]
pub struct HostFilesystem {
    prefix_root: SmallVec<[u8; 256]>,
}

impl HostFilesystem {
    /// new - Membuat `HostFilesystem` dengan direktori root `prefix_root` (tanpa `\0` wajib).
    ///
    /// # Parameters
    /// - `prefix_root`: Byte path direktori prefix Linux.
    ///
    /// # Returns
    /// Instance `HostFilesystem` baru.
    ///
    /// # Context
    /// Menyimpan prefix inline hingga 256 byte.
    pub fn new(prefix_root: &[u8]) -> Self {
        let trimmed = prefix_root.strip_suffix(&[0]).unwrap_or(prefix_root);
        let mut root = SmallVec::<[u8; 256]>::new();
        if trimmed.is_empty() {
            root.push(b'.');
        } else {
            root.extend_from_slice(trimmed);
        }
        Self { prefix_root: root }
    }

    /// prefix_root - Mengembalikan byte path root prefix tanpa byte null akhir.
    ///
    /// # Returns
    /// Slice `&[u8]` direktori root prefix.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn prefix_root(&self) -> &[u8] {
        &self.prefix_root
    }

    /// resolve_existing_path - Menyelesaikan path Windows ke path Linux null-terminated yang sudah ada.
    ///
    /// # Parameters
    /// - `windows_path`: Path Windows (`C:\...` atau relatif).
    ///
    /// # Returns
    /// `SmallVec<[u8; 256]>` path Linux null-terminated.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed(Errno::ENOENT)` bila path tidak ditemukan
    /// atau ditolak oleh `translate_windows_path`.
    ///
    /// # Context
    /// Pencarian dilakukan case-insensitive per segmen melalui `getdents64`.
    pub fn resolve_existing_path(
        &self,
        windows_path: &str,
    ) -> Result<SmallVec<[u8; 256]>, HostError> {
        let parsed = translate_windows_path(windows_path)
            .map_err(|_| HostError::SyscallFailed(Errno::ENOENT))?;
        let mut current = self.prefix_root.clone();
        for segment in &parsed.segments {
            let Some(actual) = match_child_case_insensitive(&current, segment) else {
                return Err(HostError::SyscallFailed(Errno::ENOENT));
            };
            push_segment(&mut current, &actual);
        }
        Ok(push_nul(&current))
    }

    /// resolve_path_for_create - Menyelesaikan path Windows untuk pembuatan file/direktori baru.
    ///
    /// Segmen induk dicocokkan case-insensitive; segmen terakhir mempertahankan nama aktual
    /// bila sudah ada, atau nama asli permintaan bila belum ada.
    ///
    /// # Parameters
    /// - `windows_path`: Path Windows target.
    ///
    /// # Returns
    /// `SmallVec<[u8; 256]>` path Linux null-terminated.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed(Errno::ENOENT)` bila direktori induk tidak ada
    /// atau path tidak valid.
    ///
    /// # Context
    /// Menjamin tidak ada path traversal keluar dari `prefix_root`.
    pub fn resolve_path_for_create(
        &self,
        windows_path: &str,
    ) -> Result<SmallVec<[u8; 256]>, HostError> {
        let parsed = translate_windows_path(windows_path)
            .map_err(|_| HostError::SyscallFailed(Errno::ENOENT))?;
        let last_index = parsed.segments.len().saturating_sub(1);
        let mut current = self.prefix_root.clone();

        for (index, segment) in parsed.segments.iter().enumerate() {
            if let Some(actual) = match_child_case_insensitive(&current, segment) {
                push_segment(&mut current, &actual);
            } else if index == last_index {
                push_segment(&mut current, segment);
            } else {
                return Err(HostError::SyscallFailed(Errno::ENOENT));
            }
        }
        Ok(push_nul(&current))
    }

    /// open_file - Membuka atau membuat berkas sesuai mode akses dan disposisi Win32.
    ///
    /// # Parameters
    /// - `windows_path`: Path Windows target.
    /// - `access`: Mode akses (`ReadOnly`, `WriteOnly`, `ReadWrite`).
    /// - `disposition`: Disposisi pembukaan/pembuatan Win32.
    ///
    /// # Returns
    /// `FileDescriptor` terbuka.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila resolusi atau `openat` gagal.
    ///
    /// # Context
    /// Menggunakan `O_CLOEXEC` agar fd tidak bocor saat eksekusi anak.
    pub fn open_file(
        &self,
        windows_path: &str,
        access: FileAccessMode,
        disposition: FileCreationDisposition,
    ) -> Result<FileDescriptor, HostError> {
        self.open_file_internal(windows_path, access, disposition, 0)
    }

    /// open_file_append - Membuka atau membuat berkas dengan flag `O_APPEND`.
    ///
    /// # Parameters
    /// - `windows_path`: Path Windows target.
    /// - `access`: Mode akses (`WriteOnly` atau `ReadWrite`).
    /// - `disposition`: Disposisi pembukaan/pembuatan Win32.
    ///
    /// # Returns
    /// `FileDescriptor` terbuka dengan mode append.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila resolusi atau `openat` gagal.
    ///
    /// # Context
    /// Dipakai oleh `msvcrt.dll!fopen`/`_wfopen` mode `"a"` / `"a+"`.
    pub fn open_file_append(
        &self,
        windows_path: &str,
        access: FileAccessMode,
        disposition: FileCreationDisposition,
    ) -> Result<FileDescriptor, HostError> {
        self.open_file_internal(windows_path, access, disposition, O_APPEND)
    }

    fn open_file_internal(
        &self,
        windows_path: &str,
        access: FileAccessMode,
        disposition: FileCreationDisposition,
        extra_flags: i32,
    ) -> Result<FileDescriptor, HostError> {
        let access_flag = match access {
            FileAccessMode::ReadOnly => O_RDONLY,
            FileAccessMode::WriteOnly => O_WRONLY,
            FileAccessMode::ReadWrite => O_RDWR,
        };
        let (path_nul, disp_flags) = match disposition {
            FileCreationDisposition::CreateNew => (
                self.resolve_path_for_create(windows_path)?,
                O_CREAT | O_EXCL,
            ),
            FileCreationDisposition::CreateAlways => (
                self.resolve_path_for_create(windows_path)?,
                O_CREAT | O_TRUNC,
            ),
            FileCreationDisposition::OpenExisting => {
                (self.resolve_existing_path(windows_path)?, 0)
            }
            FileCreationDisposition::OpenAlways => {
                (self.resolve_path_for_create(windows_path)?, O_CREAT)
            }
            FileCreationDisposition::TruncateExisting => {
                (self.resolve_existing_path(windows_path)?, O_TRUNC)
            }
        };
        sys_openat(
            FileDescriptor::AT_FDCWD,
            &path_nul,
            access_flag | disp_flags | extra_flags | O_CLOEXEC,
            0o644,
        )
        .map_err(HostError::SyscallFailed)
    }

    /// create_directory - Membuat direktori baru di dalam `prefix_root`.
    ///
    /// # Parameters
    /// - `windows_path`: Path Windows direktori target.
    ///
    /// # Returns
    /// `Ok(())` bila direktori berhasil dibuat.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` (termasuk `EEXIST`) bila gagal.
    ///
    /// # Context
    /// Memakai `sys_mkdirat` tanpa fallback.
    pub fn create_directory(&self, windows_path: &str) -> Result<(), HostError> {
        let path_nul = self.resolve_path_for_create(windows_path)?;
        sys_mkdirat(FileDescriptor::AT_FDCWD, &path_nul, 0o755).map_err(HostError::SyscallFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{SEEK_SET, sys_ftruncate, sys_lseek, sys_nanosleep, sys_read, sys_write};

    #[test]
    fn filesystem_resolves_case_insensitive_nested_path_and_creates_directory() {
        let pid = crate::syscall::sys_getpid();
        let mut root = SmallVec::<[u8; 64]>::new();
        root.extend_from_slice(b"/tmp/win64_fs_test_");
        let mut num_buf = [0u8; 16];
        let mut n = pid;
        let mut digits = 0usize;
        if n == 0 {
            num_buf[0] = b'0';
            digits = 1;
        } else {
            while n > 0 {
                num_buf[digits] = b'0' + u8::try_from(n % 10).unwrap_or(0);
                n /= 10;
                digits += 1;
            }
        }
        for i in (0..digits).rev() {
            root.push(num_buf[i]);
        }
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &root_nul, 0o755);

        let fs = HostFilesystem::new(&root);
        let _ = fs.create_directory(r"C:\SubDir");
        let fd = match fs.open_file(
            r"C:\subdir\Hello.TXT",
            FileAccessMode::ReadWrite,
            FileCreationDisposition::CreateAlways,
        ) {
            Ok(f) => f,
            Err(err) => panic!("expected file creation: {err:?}"),
        };
        assert_eq!(sys_write(fd, b"abcdef"), Ok(6));
        assert_eq!(sys_ftruncate(fd, 4), Ok(()));
        assert_eq!(sys_lseek(fd, 0, SEEK_SET), Ok(0));
        let mut out = [0u8; 4];
        assert_eq!(sys_read(fd, &mut out), Ok(4));
        assert_eq!(&out, b"abcd");
        assert_eq!(sys_close(fd), Ok(()));

        let reopened = match fs.open_file(
            r"c:\SUBDIR\hello.txt",
            FileAccessMode::ReadOnly,
            FileCreationDisposition::OpenExisting,
        ) {
            Ok(f) => f,
            Err(err) => panic!("expected case-insensitive reopen: {err:?}"),
        };
        let _ = sys_close(reopened);
        assert_eq!(sys_nanosleep(1_000_000), Ok(()));
    }

    #[test]
    fn filesystem_rejects_traversal_and_non_c_drive() {
        let fs = HostFilesystem::new(b"/tmp");
        assert_eq!(
            fs.resolve_existing_path(r"C:\..\etc\passwd"),
            Err(HostError::SyscallFailed(Errno::ENOENT))
        );
        assert_eq!(
            fs.resolve_existing_path(r"D:\file.txt"),
            Err(HostError::SyscallFailed(Errno::ENOENT))
        );
    }
}
