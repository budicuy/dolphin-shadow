// Copyright (c) budicuy by dolphin developer 2026
//! Resolver filesystem prefix Linux case-insensitive (`C:\...` -> `<prefix>/...`).

use smallvec::SmallVec;
use windows_runtime::core::compat_config::PrefixMode;
use windows_runtime::core::nt_types::{FileAccessMode, FileCreationDisposition};
use windows_runtime::core::path::{
    DriveLetter, DriveMap, host_path_to_windows_path, resolve_windows_path_with_drives,
};

use crate::HostError;
use crate::platform::syscall::{
    Errno, FileDescriptor, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_PATH, O_RDONLY,
    O_RDWR, O_TRUNC, O_WRONLY, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, sys_close, sys_getdents64,
    sys_lstat, sys_mkdirat, sys_openat, sys_symlinkat,
};

const MAX_FONT_SCAN_DEPTH: usize = 6;

/// DirectoryEntryKind - Jenis entri direktori untuk `FindFirstFile*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryEntryKind {
    /// Berkas reguler.
    File,
    /// Direktori.
    Directory,
}

/// DirectoryEntryInfo - Metadata ringkas satu entri direktori hasil `list_directory_entries`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntryInfo {
    /// Nama berkas/folder tanpa path induk.
    pub name: SmallVec<[u8; 64]>,
    /// Jenis entri (`File` atau `Directory`).
    pub kind: DirectoryEntryKind,
    /// Ukuran berkas dalam byte (`0` untuk direktori).
    pub size: u64,
    /// Detik modifikasi terakhir (`st_mtime_sec`).
    pub mtime_sec: i64,
}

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
fn exact_path_exists(path_nul: &[u8]) -> bool {
    match sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_PATH | O_CLOEXEC, 0) {
        Ok(fd) => {
            let _ = sys_close(fd);
            true
        }
        Err(_) => false,
    }
}

fn exact_dir_exists(path_nul: &[u8]) -> bool {
    match sys_openat(
        FileDescriptor::AT_FDCWD,
        path_nul,
        O_PATH | O_DIRECTORY | O_CLOEXEC,
        0,
    ) {
        Ok(fd) => {
            let _ = sys_close(fd);
            true
        }
        Err(_) => false,
    }
}

/// match_child_case_insensitive - Mencari entri direktori yang cocok (jalur cepat eksak dulu, baru `getdents64`).
///
/// # Parameters
/// - `dir_path`: Path direktori Linux tanpa `\0` akhir.
/// - `target_name`: Nama segmen target.
///
/// # Returns
/// `Some(SmallVec<[u8; 64]>)` nama aktual pada disk bila ditemukan.
///
/// # Context
/// Mencoba lookup kernel `O_PATH` persis huruf terlebih dahulu agar direktori besar (10.000+ berkas)
/// selesai dalam 1 syscall O(1); jatuh ke pemindaian `sys_getdents64` hanya bila casing berbeda.
fn match_child_case_insensitive(dir_path: &[u8], target_name: &[u8]) -> Option<SmallVec<[u8; 64]>> {
    // Jalur cepat O(1): coba nama eksak langsung melalui dcache kernel tanpa membuka direktori.
    if !target_name.is_empty() && !target_name.contains(&b'/') {
        let mut exact = SmallVec::<[u8; 256]>::new();
        exact.extend_from_slice(if dir_path.is_empty() { b"." } else { dir_path });
        push_segment(&mut exact, target_name);
        let exact_nul = push_nul(&exact);
        if exact_path_exists(&exact_nul) {
            let mut found = SmallVec::<[u8; 64]>::new();
            found.extend_from_slice(target_name);
            return Some(found);
        }
    }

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

fn is_supported_font_extension(name: &[u8]) -> bool {
    if name.len() < 4 {
        return false;
    }
    let ext = &name[name.len() - 4..];
    ext.eq_ignore_ascii_case(b".ttf")
        || ext.eq_ignore_ascii_case(b".otf")
        || ext.eq_ignore_ascii_case(b".ttc")
}

fn sync_fonts_dir_bounded(src_dir: &[u8], dest_fonts_dir: &[u8], depth: usize) -> usize {
    if depth > MAX_FONT_SCAN_DEPTH {
        return 0;
    }
    let mut dir_nul = SmallVec::<[u8; 256]>::new();
    dir_nul.extend_from_slice(src_dir);
    dir_nul.push(0);
    let Ok(dir_fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &dir_nul,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        0,
    ) else {
        return 0;
    };

    let mut synced = 0usize;
    let mut buffer = [0u8; 4096];
    while let Ok(read_bytes) = sys_getdents64(dir_fd, &mut buffer) {
        if read_bytes == 0 {
            break;
        }
        let mut cursor = 0usize;
        while cursor + DIRENT_HEADER_MIN_SIZE <= read_bytes {
            let reclen = usize::from(u16::from_le_bytes([
                buffer[cursor + 16],
                buffer[cursor + 17],
            ]));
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
            if entry_name != b"." && entry_name != b".." && !entry_name.is_empty() {
                let mut child = SmallVec::<[u8; 256]>::new();
                child.extend_from_slice(src_dir);
                push_segment(&mut child, entry_name);
                let child_nul = push_nul(&child);
                if let Ok(st) = sys_lstat(&child_nul) {
                    let ftype = st.st_mode & S_IFMT;
                    // Jangan pernah mengikuti symlink direktori untuk menghindari loop tak hingga.
                    if ftype == S_IFLNK {
                        // Lewati symlink agar tidak melingkar.
                    } else if ftype == S_IFDIR {
                        synced = synced.saturating_add(sync_fonts_dir_bounded(
                            &child,
                            dest_fonts_dir,
                            depth.saturating_add(1),
                        ));
                    } else if ftype == S_IFREG && is_supported_font_extension(entry_name) {
                        let mut link_path = SmallVec::<[u8; 256]>::new();
                        link_path.extend_from_slice(dest_fonts_dir);
                        push_segment(&mut link_path, entry_name);
                        let link_nul = push_nul(&link_path);
                        if sys_symlinkat(&child_nul, FileDescriptor::AT_FDCWD, &link_nul).is_ok() {
                            synced = synced.saturating_add(1);
                        }
                    }
                }
            }
            cursor += reclen;
        }
    }
    let _ = sys_close(dir_fd);
    synced
}

/// HostFilesystem - Penerjemah path Windows ke filesystem Linux dengan mode dual-prefix.
#[derive(Clone, Debug)]
pub struct HostFilesystem {
    prefix_root: SmallVec<[u8; 256]>,
    drive_map: DriveMap,
    prefix_mode: PrefixMode,
    virtual_files: SmallVec<[SmallVec<[u8; 128]>; 4]>,
}

impl HostFilesystem {
    /// new - Membuat `HostFilesystem` mode legacy datar (`C:\` langsung ke `prefix_root`, nol efek samping).
    ///
    /// # Parameters
    /// - `prefix_root`: Byte path direktori prefix Linux.
    ///
    /// # Returns
    /// Instance `HostFilesystem` baru dalam mode `PrefixMode::FlatLegacy`.
    ///
    /// # Context
    /// Menyimpan prefix inline hingga 256 byte; tidak membuat folder `drive_c/` atau symlink `Fonts/`.
    pub fn new(prefix_root: &[u8]) -> Self {
        let trimmed = prefix_root.strip_suffix(&[0]).unwrap_or(prefix_root);
        let mut root = SmallVec::<[u8; 256]>::new();
        if trimmed.is_empty() {
            root.push(b'.');
        } else {
            root.extend_from_slice(trimmed);
        }
        let drive_map = DriveMap::flat_legacy(&root);
        Self {
            prefix_root: root,
            drive_map,
            prefix_mode: PrefixMode::FlatLegacy,
            virtual_files: SmallVec::new(),
        }
    }

    /// new_with_drives - Membuat `HostFilesystem` dengan `DriveMap` non-`Z:` dan `PrefixMode` eksplisit.
    ///
    /// # Parameters
    /// - `drive_map`: Peta drive DOS aktif (tanpa `Z:`).
    /// - `prefix_mode`: `FlatLegacy` atau `ThinPrefix`.
    ///
    /// # Returns
    /// Instance `HostFilesystem` baru.
    pub fn new_with_drives(drive_map: DriveMap, prefix_mode: PrefixMode) -> Self {
        let mut root = SmallVec::<[u8; 256]>::new();
        if let Some(c_map) = drive_map.find_drive(DriveLetter::C) {
            let c_root = c_map.host_root();
            if prefix_mode == PrefixMode::ThinPrefix {
                if let Some(parent) = c_root.strip_suffix(b"/drive_c") {
                    root.extend_from_slice(if parent.is_empty() { b"/" } else { parent });
                } else {
                    root.extend_from_slice(c_root);
                }
            } else {
                root.extend_from_slice(c_root);
            }
        } else {
            root.push(b'.');
        }
        Self {
            prefix_root: root,
            drive_map,
            prefix_mode,
            virtual_files: SmallVec::new(),
        }
    }

    /// set_virtual_files - Mendaftarkan daftar akhiran path virtual read-only 0-byte.
    pub fn set_virtual_files(&mut self, suffixes: &[SmallVec<[u8; 128]>]) {
        self.virtual_files.clear();
        for suf in suffixes {
            self.virtual_files.push(suf.clone());
        }
    }

    fn matches_virtual_file(&self, windows_path: &str) -> bool {
        self.virtual_files.iter().any(|suf| {
            core::str::from_utf8(suf)
                .is_ok_and(|s| windows_runtime::core::compat_config::path_matches_virtual_suffix(windows_path, s))
        })
    }

    /// prefix_root - Mengembalikan byte path root prefix tanpa byte null akhir.
    pub fn prefix_root(&self) -> &[u8] {
        &self.prefix_root
    }

    /// drive_map - Mengembalikan referensi `DriveMap` aktif.
    pub fn drive_map(&self) -> &DriveMap {
        &self.drive_map
    }

    /// prefix_mode - Mengembalikan mode tata letak prefix aktif.
    pub fn prefix_mode(&self) -> PrefixMode {
        self.prefix_mode
    }

    /// host_path_to_windows_path - Mengonversi path host Linux ke path Windows berdasarkan `DriveMap`.
    pub fn host_path_to_windows_path(&self, host_path: &[u8]) -> Option<SmallVec<[u8; 256]>> {
        host_path_to_windows_path(host_path, &self.drive_map)
    }

    /// initialize_thin_prefix - Membuat struktur folder `drive_c/` standar hanya pada `ThinPrefix`.
    ///
    /// Pada `PrefixMode::FlatLegacy`, fungsi ini langsung mengembalikan `Ok(())` tanpa menyentuh disk.
    pub fn initialize_thin_prefix(&self) -> Result<(), HostError> {
        crate::platform::prefix_materializer::materialize_thin_prefix_layout(self)
    }

    /// sync_system_fonts - Menyinkronkan symlink font `.ttf`/`.otf`/`.ttc` dari folder font sistem Linux modern.
    pub fn sync_system_fonts(&self) -> usize {
        if self.prefix_mode != PrefixMode::ThinPrefix {
            return 0;
        }
        let mut user_fonts = SmallVec::<[u8; 256]>::new();
        if let Some(home) = crate::win32::kernel32::lookup_env_value(b"HOME")
            && !home.is_empty()
        {
            user_fonts.extend_from_slice(&home);
            user_fonts.extend_from_slice(b"/.local/share/fonts");
        }
        let mut sources = SmallVec::<[&[u8]; 4]>::new();
        sources.push(b"/usr/share/fonts");
        sources.push(b"/usr/local/share/fonts");
        sources.push(b"/run/current-system/sw/share/X11/fonts");
        if !user_fonts.is_empty() {
            sources.push(user_fonts.as_slice());
        }
        self.sync_system_fonts_from_sources(&sources)
    }

    /// sync_system_fonts_from_sources - Menyinkronkan symlink berkas font reguler secara terbatas dan aman.
    ///
    /// Tidak pernah mengikuti symlink direktori (`sys_lstat`) dan mengabaikan direktori tak terbaca
    /// maupun target symlink yang sudah ada (`EEXIST`).
    pub fn sync_system_fonts_from_sources(&self, sources: &[&[u8]]) -> usize {
        if self.prefix_mode != PrefixMode::ThinPrefix {
            return 0;
        }
        let mut fonts_dest = self.prefix_root.clone();
        push_segment(&mut fonts_dest, b"drive_c/windows/Fonts");
        let mut count = 0usize;
        for src in sources {
            let mut src_buf = SmallVec::<[u8; 256]>::new();
            src_buf.extend_from_slice(src.strip_suffix(&[0]).unwrap_or(src));
            count = count.saturating_add(sync_fonts_dir_bounded(&src_buf, &fonts_dest, 0));
        }
        count = count.saturating_add(
            crate::platform::prefix_materializer::sync_windows_ui_font_aliases(self),
        );
        count
    }

    /// resolve_existing_path - Menyelesaikan path Windows ke path Linux null-terminated yang sudah ada.
    pub fn resolve_existing_path(
        &self,
        windows_path: &str,
    ) -> Result<SmallVec<[u8; 256]>, HostError> {
        let parsed = resolve_windows_path_with_drives(windows_path, &self.drive_map)
            .map_err(|_| HostError::SyscallFailed(Errno::ENOENT))?;
        let drive_mapping = self
            .drive_map
            .find_drive(parsed.drive)
            .ok_or(HostError::SyscallFailed(Errno::ENOENT))?;

        // Jalur cepat O(1): uji path eksak langsung lewat satu syscall `O_PATH` sebelum scan segmen.
        let mut direct = SmallVec::<[u8; 256]>::new();
        direct.extend_from_slice(drive_mapping.host_root());
        for segment in &parsed.segments.segments {
            push_segment(&mut direct, segment);
        }
        let direct_nul = push_nul(&direct);
        if exact_path_exists(&direct_nul) {
            return Ok(direct_nul);
        }

        let mut current = SmallVec::<[u8; 256]>::new();
        current.extend_from_slice(drive_mapping.host_root());
        for segment in &parsed.segments.segments {
            let Some(actual) = match_child_case_insensitive(&current, segment) else {
                return Err(HostError::SyscallFailed(Errno::ENOENT));
            };
            push_segment(&mut current, &actual);
        }
        Ok(push_nul(&current))
    }

    /// resolve_path_for_create - Menyelesaikan path Windows untuk pembuatan file/direktori baru.
    pub fn resolve_path_for_create(
        &self,
        windows_path: &str,
    ) -> Result<SmallVec<[u8; 256]>, HostError> {
        let parsed = resolve_windows_path_with_drives(windows_path, &self.drive_map)
            .map_err(|_| HostError::SyscallFailed(Errno::ENOENT))?;
        let drive_mapping = self
            .drive_map
            .find_drive(parsed.drive)
            .ok_or(HostError::SyscallFailed(Errno::ENOENT))?;
        let segs = &parsed.segments.segments;
        if segs.is_empty() {
            let mut root = SmallVec::<[u8; 256]>::new();
            root.extend_from_slice(drive_mapping.host_root());
            return Ok(push_nul(&root));
        }
        let last_index = segs.len().saturating_sub(1);

        // Jalur cepat O(1): bila seluruh direktori induk persis ada, hindari pemindaian semua segmen atas.
        let mut direct_parent = SmallVec::<[u8; 256]>::new();
        direct_parent.extend_from_slice(drive_mapping.host_root());
        for segment in &segs[..last_index] {
            push_segment(&mut direct_parent, segment);
        }
        let parent_nul = push_nul(&direct_parent);
        if exact_dir_exists(&parent_nul) {
            let last = &segs[last_index];
            let mut exact_full = direct_parent.clone();
            push_segment(&mut exact_full, last);
            let exact_full_nul = push_nul(&exact_full);
            if exact_path_exists(&exact_full_nul) {
                return Ok(exact_full_nul);
            }
            if let Some(actual) = match_child_case_insensitive(&direct_parent, last) {
                push_segment(&mut direct_parent, &actual);
                return Ok(push_nul(&direct_parent));
            }
            return Ok(exact_full_nul);
        }

        let mut current = SmallVec::<[u8; 256]>::new();
        current.extend_from_slice(drive_mapping.host_root());

        for (index, segment) in segs.iter().enumerate() {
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

    /// stat_entry - Mengambil `DirectoryEntryInfo` satu berkas/folder tunggal secara O(1) tanpa scan direktori.
    ///
    /// # Parameters
    /// - `windows_path`: Path Windows tanpa wildcard (`*`/`?`).
    ///
    /// # Returns
    /// `DirectoryEntryInfo` lengkap (nama aktual di disk, jenis, ukuran, mtime).
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila berkas tidak ditemukan atau `lstat` gagal.
    pub fn stat_entry(&self, windows_path: &str) -> Result<DirectoryEntryInfo, HostError> {
        if self.matches_virtual_file(windows_path) {
            let base = windows_path
                .rsplit(['\\', '/'])
                .find(|seg| !seg.is_empty())
                .unwrap_or(windows_path);
            let mut name = SmallVec::<[u8; 64]>::new();
            name.extend_from_slice(base.as_bytes());
            return Ok(DirectoryEntryInfo {
                name,
                kind: DirectoryEntryKind::File,
                size: 0,
                mtime_sec: 0,
            });
        }
        let path_nul = self.resolve_existing_path(windows_path)?;
        let st = sys_lstat(&path_nul).map_err(HostError::SyscallFailed)?;
        let path_bytes = path_nul.strip_suffix(&[0]).unwrap_or(&path_nul);
        let base_bytes = path_bytes
            .rsplit(|&b| b == b'/')
            .find(|seg| !seg.is_empty())
            .unwrap_or(path_bytes);
        let is_dir = (st.st_mode & S_IFMT) == S_IFDIR;
        let size = if is_dir {
            0
        } else {
            u64::try_from(st.st_size.max(0)).unwrap_or(0)
        };
        let mut name = SmallVec::<[u8; 64]>::new();
        name.extend_from_slice(base_bytes);
        Ok(DirectoryEntryInfo {
            name,
            kind: if is_dir {
                DirectoryEntryKind::Directory
            } else {
                DirectoryEntryKind::File
            },
            size,
            mtime_sec: st.st_mtime_sec,
        })
    }

    /// list_directory_entries - Membaca daftar berkas & subfolder untuk `FindFirstFile*`.
    pub fn list_directory_entries(
        &self,
        windows_dir: &str,
    ) -> Result<SmallVec<[DirectoryEntryInfo; 32]>, HostError> {
        self.list_directory_entries_filtered(windows_dir, |_| true)
    }

    /// list_directory_entries_filtered - Membaca entri direktori yang lolos `pred`, menghindari `lstat` pada entri tak cocok.
    pub fn list_directory_entries_filtered<F: FnMut(&[u8]) -> bool>(
        &self,
        windows_dir: &str,
        mut pred: F,
    ) -> Result<SmallVec<[DirectoryEntryInfo; 32]>, HostError> {
        let dir_nul = self.resolve_existing_path(windows_dir)?;
        let dir_bytes = dir_nul.strip_suffix(&[0]).unwrap_or(&dir_nul);
        let dir_fd = sys_openat(
            FileDescriptor::AT_FDCWD,
            &dir_nul,
            O_RDONLY | O_DIRECTORY | O_CLOEXEC,
            0,
        )
        .map_err(HostError::SyscallFailed)?;

        let mut entries = SmallVec::<[DirectoryEntryInfo; 32]>::new();
        let mut buffer = [0u8; 4096];
        while let Ok(read_bytes) = sys_getdents64(dir_fd, &mut buffer) {
            if read_bytes == 0 {
                break;
            }
            let mut cursor = 0usize;
            while cursor + DIRENT_HEADER_MIN_SIZE <= read_bytes {
                let reclen = usize::from(u16::from_le_bytes([
                    buffer[cursor + 16],
                    buffer[cursor + 17],
                ]));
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
                if entry_name != b"."
                    && entry_name != b".."
                    && !entry_name.is_empty()
                    && pred(entry_name)
                {
                    let mut child_path = SmallVec::<[u8; 256]>::new();
                    child_path.extend_from_slice(dir_bytes);
                    push_segment(&mut child_path, entry_name);
                    let child_nul = push_nul(&child_path);
                    let (kind, size, mtime_sec) = match sys_lstat(&child_nul) {
                        Ok(st) => {
                            let is_dir = (st.st_mode & S_IFMT) == S_IFDIR;
                            let sz = if is_dir {
                                0
                            } else {
                                u64::try_from(st.st_size.max(0)).unwrap_or(0)
                            };
                            (
                                if is_dir {
                                    DirectoryEntryKind::Directory
                                } else {
                                    DirectoryEntryKind::File
                                },
                                sz,
                                st.st_mtime_sec,
                            )
                        }
                        Err(_) => (DirectoryEntryKind::File, 0, 0),
                    };
                    let mut name = SmallVec::<[u8; 64]>::new();
                    name.extend_from_slice(entry_name);
                    entries.push(DirectoryEntryInfo {
                        name,
                        kind,
                        size,
                        mtime_sec,
                    });
                }
                cursor += reclen;
            }
        }
        let _ = sys_close(dir_fd);
        Ok(entries)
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
        if matches!(access, FileAccessMode::ReadOnly)
            && matches!(disposition, FileCreationDisposition::OpenExisting | FileCreationDisposition::OpenAlways)
            && self.matches_virtual_file(windows_path)
            && self.resolve_existing_path(windows_path).is_err()
        {
            return crate::platform::syscall::sys_memfd_create(b"virt_flag\0", 1 /* MFD_CLOEXEC */)
                .map_err(HostError::SyscallFailed);
        }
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
#[path = "filesystem_tests.rs"]
mod tests;
