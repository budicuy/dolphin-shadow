// Copyright (c) budicuy by dolphin developer 2026
//! Materialisasi disk `ThinPrefix`: `system32/*.dll` atomik ber-stamp, `catroot`, `Temp`, `syswow64`, dan 12 alias font UI.

use smallvec::SmallVec;
use windows_runtime::core::compat_config::PrefixMode;

use crate::HostError;
use crate::platform::filesystem::HostFilesystem;
use crate::platform::syscall::{
    Errno, FileDescriptor, O_CLOEXEC, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, sys_close,
    sys_mkdirat, sys_openat, sys_read, sys_renameat, sys_symlinkat, sys_unlinkat, sys_write,
};

/// GUID subsistem katalog Authenticode default Windows (`{127d0a1d-4ef2-11d1-8608-00c04fc295ee}`).
pub const CATROOT_DEFAULT_GUID: &str = "{127d0a1d-4ef2-11d1-8608-00c04fc295ee}";
const MATERIALIZER_FORMAT_VERSION: u64 = 1;

fn push_segment(buf: &mut SmallVec<[u8; 256]>, seg: &[u8]) {
    if !buf.is_empty() && !buf.ends_with(b"/") {
        buf.push(b'/');
    }
    buf.extend_from_slice(seg.strip_prefix(b"/").unwrap_or(seg));
}

fn push_nul(buf: &[u8]) -> SmallVec<[u8; 256]> {
    let mut out = SmallVec::<[u8; 256]>::new();
    out.extend_from_slice(buf);
    if out.last() != Some(&0) {
        out.push(0);
    }
    out
}

fn ensure_dir_recursive(root: &[u8], rel: &[u8]) -> Result<(), HostError> {
    let mut cur = SmallVec::<[u8; 256]>::new();
    cur.extend_from_slice(root);
    for seg in rel.split(|&b| b == b'/') {
        if seg.is_empty() {
            continue;
        }
        push_segment(&mut cur, seg);
        let nul = push_nul(&cur);
        match sys_mkdirat(FileDescriptor::AT_FDCWD, &nul, 0o755) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(err) => return Err(HostError::SyscallFailed(err)),
        }
    }
    Ok(())
}

/// stamp_key_for_pe - Menghitung kunci stamp FNV-1a 64-bit mencakup versi, flag DOS stub, dan byte PE64.
pub fn stamp_key_for_pe(dll_name: &str, bytes: &[u8], compat_dos_stub: bool) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    let mix = |hash: &mut u64, data: &[u8]| {
        for &b in data {
            *hash ^= u64::from(b);
            *hash = hash.wrapping_mul(0x0100_0000_01B3);
        }
    };
    mix(&mut h, &MATERIALIZER_FORMAT_VERSION.to_le_bytes());
    mix(&mut h, &[u8::from(compat_dos_stub)]);
    mix(&mut h, dll_name.as_bytes());
    mix(&mut h, &(u64::try_from(bytes.len()).unwrap_or(0)).to_le_bytes());
    mix(&mut h, bytes);
    h
}

/// materialize_thin_prefix_layout - Membuat direktori standar `ThinPrefix` (nol efek samping di `FlatLegacy`).
pub fn materialize_thin_prefix_layout(fs: &HostFilesystem) -> Result<(), HostError> {
    if fs.prefix_mode() != PrefixMode::ThinPrefix {
        return Ok(());
    }
    let root = fs.prefix_root();
    let rel_dirs: &[&[u8]] = &[
        b"drive_c",
        b"drive_c/dxvk_cache",
        b"drive_c/windows",
        b"drive_c/windows/system32",
        b"drive_c/windows/system32/drivers",
        b"drive_c/windows/system32/catroot",
        b"drive_c/windows/system32/catroot/{127d0a1d-4ef2-11d1-8608-00c04fc295ee}",
        b"drive_c/windows/syswow64",
        b"drive_c/windows/Temp",
        b"drive_c/windows/Fonts",
        b"drive_c/Program Files",
        b"drive_c/Program Files/Common Files",
        b"drive_c/Program Files (x86)",
        b"drive_c/ProgramData",
        b"drive_c/users/Public/Documents",
        b"drive_c/users/player/Documents",
        b"drive_c/users/player/AppData/Local",
        b"drive_c/users/player/AppData/LocalLow",
        b"drive_c/users/player/AppData/Roaming",
    ];
    for rel in rel_dirs {
        ensure_dir_recursive(root, rel)?;
    }
    Ok(())
}

/// sync_windows_ui_font_aliases - Membuat hingga 12 symlink alias font UI Windows di `drive_c/windows/Fonts/`.
pub fn sync_windows_ui_font_aliases(fs: &HostFilesystem) -> usize {
    if fs.prefix_mode() != PrefixMode::ThinPrefix {
        return 0;
    }
    const ALIASES: &[(&str, &[&str])] = &[
        ("arial.ttf", &["/usr/share/fonts/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/LiberationSans-Regular.ttf", "/usr/share/fonts/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/google-noto/NotoSans-Regular.ttf", "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf", "/usr/share/fonts/truetype/NotoSans-Regular.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", "/usr/share/fonts/truetype/DejaVuSans.ttf", "/run/current-system/sw/share/X11/fonts/LiberationSans-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSans.ttf"]),
        ("arialbd.ttf", &["/usr/share/fonts/liberation/LiberationSans-Bold.ttf", "/usr/share/fonts/liberation-sans/LiberationSans-Bold.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf", "/usr/share/fonts/truetype/LiberationSans-Bold.ttf", "/usr/share/fonts/noto/NotoSans-Bold.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf", "/usr/share/fonts/google-noto/NotoSans-Bold.ttf", "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf", "/usr/share/fonts/truetype/NotoSans-Bold.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/DejaVuSans-Bold.ttf", "/run/current-system/sw/share/X11/fonts/LiberationSans-Bold.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSans-Bold.ttf"]),
        ("segoeui.ttf", &["/usr/share/fonts/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/google-noto/NotoSans-Regular.ttf", "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf", "/usr/share/fonts/truetype/NotoSans-Regular.ttf", "/usr/share/fonts/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/LiberationSans-Regular.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", "/usr/share/fonts/truetype/DejaVuSans.ttf", "/run/current-system/sw/share/X11/fonts/NotoSans-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSans.ttf"]),
        ("segoeuib.ttf", &["/usr/share/fonts/noto/NotoSans-Bold.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf", "/usr/share/fonts/google-noto/NotoSans-Bold.ttf", "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf", "/usr/share/fonts/truetype/NotoSans-Bold.ttf", "/usr/share/fonts/liberation/LiberationSans-Bold.ttf", "/usr/share/fonts/liberation-sans/LiberationSans-Bold.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf", "/usr/share/fonts/truetype/LiberationSans-Bold.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/DejaVuSans-Bold.ttf", "/run/current-system/sw/share/X11/fonts/NotoSans-Bold.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSans-Bold.ttf"]),
        ("micross.ttf", &["/usr/share/fonts/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/LiberationSans-Regular.ttf", "/usr/share/fonts/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/google-noto/NotoSans-Regular.ttf", "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", "/usr/share/fonts/truetype/DejaVuSans.ttf", "/run/current-system/sw/share/X11/fonts/LiberationSans-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSans.ttf"]),
        ("verdana.ttf", &["/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/DejaVuSans.ttf", "/usr/share/fonts/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/LiberationSans-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSans.ttf"]),
        ("verdanab.ttf", &["/usr/share/fonts/TTF/DejaVuSans-Bold.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/DejaVuSans-Bold.ttf", "/usr/share/fonts/liberation/LiberationSans-Bold.ttf", "/usr/share/fonts/liberation-sans/LiberationSans-Bold.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf", "/usr/share/fonts/truetype/LiberationSans-Bold.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSans-Bold.ttf"]),
        ("times.ttf", &["/usr/share/fonts/liberation/LiberationSerif-Regular.ttf", "/usr/share/fonts/liberation-serif/LiberationSerif-Regular.ttf", "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-Regular.ttf", "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationSerif-Regular.ttf", "/usr/share/fonts/truetype/LiberationSerif-Regular.ttf", "/usr/share/fonts/TTF/DejaVuSerif.ttf", "/usr/share/fonts/dejavu-serif-fonts/DejaVuSerif.ttf", "/usr/share/fonts/truetype/DejaVuSerif.ttf", "/run/current-system/sw/share/X11/fonts/LiberationSerif-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSerif.ttf"]),
        ("georgia.ttf", &["/usr/share/fonts/TTF/DejaVuSerif.ttf", "/usr/share/fonts/dejavu-serif-fonts/DejaVuSerif.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf", "/usr/share/fonts/truetype/DejaVuSerif.ttf", "/usr/share/fonts/liberation/LiberationSerif-Regular.ttf", "/usr/share/fonts/liberation-serif/LiberationSerif-Regular.ttf", "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-Regular.ttf", "/usr/share/fonts/truetype/LiberationSerif-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSerif.ttf"]),
        ("cour.ttf", &["/usr/share/fonts/liberation/LiberationMono-Regular.ttf", "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf", "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf", "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf", "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf", "/usr/share/fonts/truetype/LiberationMono-Regular.ttf", "/usr/share/fonts/TTF/DejaVuSansMono.ttf", "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/DejaVuSansMono.ttf", "/run/current-system/sw/share/X11/fonts/LiberationMono-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSansMono.ttf"]),
        ("courbd.ttf", &["/usr/share/fonts/liberation/LiberationMono-Bold.ttf", "/usr/share/fonts/liberation-mono/LiberationMono-Bold.ttf", "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Bold.ttf", "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf", "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf", "/usr/share/fonts/truetype/LiberationMono-Bold.ttf", "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf", "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono-Bold.ttf", "/usr/share/fonts/truetype/DejaVuSansMono-Bold.ttf", "/run/current-system/sw/share/X11/fonts/LiberationMono-Bold.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSansMono-Bold.ttf"]),
        ("lucon.ttf", &["/usr/share/fonts/TTF/DejaVuSansMono.ttf", "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/DejaVuSansMono.ttf", "/usr/share/fonts/liberation/LiberationMono-Regular.ttf", "/usr/share/fonts/liberation-mono/LiberationMono-Regular.ttf", "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf", "/usr/share/fonts/truetype/LiberationMono-Regular.ttf", "/run/current-system/sw/share/X11/fonts/DejaVuSansMono.ttf"]),
    ];
    let mut created = 0usize;
    let root = fs.prefix_root();
    let _ = ensure_dir_recursive(root, b"drive_c/windows/Fonts");
    for &(alias, candidates) in ALIASES {
        let mut target_opt = None;
        for &cand in candidates {
            let cnul = push_nul(cand.as_bytes());
            if let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, &cnul, O_RDONLY | O_CLOEXEC, 0) {
                let _ = sys_close(fd);
                target_opt = Some(cnul);
                break;
            }
        }
        let Some(target_nul) = target_opt else {
            continue;
        };
        let mut dest = SmallVec::<[u8; 256]>::new();
        dest.extend_from_slice(root);
        push_segment(&mut dest, b"drive_c/windows/Fonts");
        push_segment(&mut dest, alias.as_bytes());
        let dest_nul = push_nul(&dest);
        match sys_symlinkat(&target_nul, FileDescriptor::AT_FDCWD, &dest_nul) {
            Ok(()) => created += 1,
            Err(Errno::EEXIST) => {}
            Err(_) => {}
        }
    }
    created
}

fn read_stamp_file(stamp_nul: &[u8]) -> Option<u64> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, stamp_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut buf = [0u8; 8];
    let n = sys_read(fd, &mut buf).ok()?;
    let _ = sys_close(fd);
    if n == 8 {
        Some(u64::from_le_bytes(buf))
    } else {
        None
    }
}

fn push_u32_dec(buf: &mut SmallVec<[u8; 256]>, mut val: u32) {
    let mut digits = [0u8; 10];
    let mut len = 0usize;
    if val == 0 {
        buf.push(b'0');
        return;
    }
    while val > 0 && len < digits.len() {
        digits[len] = b'0' + u8::try_from(val % 10).unwrap_or(0);
        val /= 10;
        len += 1;
    }
    while len > 0 {
        len -= 1;
        buf.push(digits[len]);
    }
}

fn write_file_atomic(dest_nul: &[u8], data: &[u8]) -> Result<(), HostError> {
    let pid = crate::platform::syscall::sys_getpid();
    let base_bytes = dest_nul.strip_suffix(&[0]).unwrap_or(dest_nul);
    let mut tmp_buf = SmallVec::<[u8; 256]>::new();
    tmp_buf.extend_from_slice(base_bytes);
    tmp_buf.extend_from_slice(b".tmp.");
    push_u32_dec(&mut tmp_buf, pid);
    let tmp_nul = push_nul(&tmp_buf);
    let fd = sys_openat(
        FileDescriptor::AT_FDCWD,
        &tmp_nul,
        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
        0o644,
    )
    .map_err(HostError::SyscallFailed)?;
    let mut written = 0usize;
    while written < data.len() {
        match sys_write(fd, &data[written..]) {
            Ok(0) => {
                let _ = sys_close(fd);
                let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &tmp_nul, 0);
                return Err(HostError::IoError("short write materializing builtin PE"));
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
        dest_nul,
    )
    .map_err(HostError::SyscallFailed)
}

/// materialize_builtin_pe_on_disk - Menulis atomik DLL PE64 ke `drive_c/windows/system32/` jika stamp berubah.
///
/// # Context
/// No-op mutlak pada `PrefixMode::FlatLegacy`.
pub fn materialize_builtin_pe_on_disk(
    fs: &HostFilesystem,
    dll_name: &str,
    bytes: &[u8],
    stamp_key: u64,
) -> Result<(), HostError> {
    if fs.prefix_mode() != PrefixMode::ThinPrefix {
        return Ok(());
    }
    materialize_thin_prefix_layout(fs)?;
    let lower = dll_name.to_ascii_lowercase();
    let mut dll_path = SmallVec::<[u8; 256]>::new();
    dll_path.extend_from_slice(fs.prefix_root());
    push_segment(&mut dll_path, b"drive_c/windows/system32");
    push_segment(&mut dll_path, lower.as_bytes());
    let dll_nul = push_nul(&dll_path);

    let mut stamp_path = dll_path.clone();
    stamp_path.extend_from_slice(b".stamp");
    let stamp_nul = push_nul(&stamp_path);

    if read_stamp_file(&stamp_nul) == Some(stamp_key)
        && let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, &dll_nul, O_RDONLY | O_CLOEXEC, 0)
    {
        let _ = sys_close(fd);
        return Ok(());
    }

    write_file_atomic(&dll_nul, bytes)?;
    write_file_atomic(&stamp_nul, &stamp_key.to_le_bytes())?;
    Ok(())
}

#[cfg(test)]
#[path = "prefix_materializer_tests.rs"]
mod tests;
