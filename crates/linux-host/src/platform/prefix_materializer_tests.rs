// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `prefix_materializer.rs`.

extern crate alloc;
use super::*;
use alloc::format;
use crate::platform::syscall::sys_fstat_size;
use windows_runtime::core::path::DriveMap;
use windows_runtime::core::pe_synth::PeSynthConfig;

fn read_disk_bytes(path: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let nul = push_nul(path);
    let fd = sys_openat(FileDescriptor::AT_FDCWD, &nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let sz = usize::try_from(sys_fstat_size(fd).ok()?).ok()?;
    let mut out = alloc::vec![0u8; sz];
    let mut pos = 0usize;
    while pos < sz {
        let n = sys_read(fd, &mut out[pos..]).ok()?;
        if n == 0 {
            break;
        }
        pos += n;
    }
    let _ = sys_close(fd);
    out.truncate(pos);
    Some(out)
}

#[test]
fn prefix_materializer_writes_ntdll_with_wine_dos_stub_0x78_and_creates_catroot() {
    let pid = crate::platform::syscall::sys_getpid();
    let root_str = format!("/tmp/win64_mat_test_{pid}");
    let root_nul = push_nul(root_str.as_bytes());
    let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &root_nul, 0o755);

    let map = DriveMap::thin_prefix(root_str.as_bytes());
    let fs = HostFilesystem::new_with_drives(map, PrefixMode::ThinPrefix);
    assert_eq!(materialize_thin_prefix_layout(&fs), Ok(()));

    // Verify default (compat=false) PE64 materialization.
    let std_img = match crate::win32::pe_export_image::map_synthesized_builtin_image(
        "ntdll.dll",
        crate::win32::ntdll::resolve_ntdll_symbol,
        PeSynthConfig {
            compat_builtin_dos_stub: false,
        },
    ) {
        Some(m) => m,
        None => panic!("expected synthesized ntdll"),
    };
    let stamp_off = stamp_key_for_pe("ntdll.dll", &std_img.disk_bytes, false);
    assert_eq!(
        materialize_builtin_pe_on_disk(&fs, "ntdll.dll", &std_img.disk_bytes, stamp_off),
        Ok(())
    );
    let disk_path = format!("{root_str}/drive_c/windows/system32/ntdll.dll");
    let Some(disk_std) = read_disk_bytes(disk_path.as_bytes()) else {
        panic!("expected materialized ntdll.dll on disk");
    };
    assert_eq!(disk_std, std_img.disk_bytes);
    assert!(!disk_std[0x40..0x60].starts_with(b"Wine builtin DLL\0"));

    // Verify catroot/{127d0a1d-...}/ and Temp/ directories exist.
    let catroot = format!("{root_str}/drive_c/windows/system32/catroot/{CATROOT_DEFAULT_GUID}");
    let temp = format!("{root_str}/drive_c/windows/Temp");
    assert!(sys_openat(FileDescriptor::AT_FDCWD, &push_nul(catroot.as_bytes()), O_RDONLY | O_CLOEXEC, 0).map(|fd| { let _ = sys_close(fd); }).is_ok());
    assert!(sys_openat(FileDescriptor::AT_FDCWD, &push_nul(temp.as_bytes()), O_RDONLY | O_CLOEXEC, 0).map(|fd| { let _ = sys_close(fd); }).is_ok());

    // Flip compat flag false -> true: stamp changes and disk file gets DOS marker at 0x40..0x51.
    let exp_img = match crate::win32::pe_export_image::map_synthesized_builtin_image(
        "ntdll.dll",
        crate::win32::ntdll::resolve_ntdll_symbol,
        PeSynthConfig {
            compat_builtin_dos_stub: true,
        },
    ) {
        Some(m) => m,
        None => panic!("expected experimental synthesized ntdll"),
    };
    let stamp_on = stamp_key_for_pe("ntdll.dll", &exp_img.disk_bytes, true);
    assert_ne!(stamp_off, stamp_on);
    assert_eq!(
        materialize_builtin_pe_on_disk(&fs, "ntdll.dll", &exp_img.disk_bytes, stamp_on),
        Ok(())
    );
    let Some(disk_exp) = read_disk_bytes(disk_path.as_bytes()) else {
        panic!("expected updated ntdll.dll on disk");
    };
    assert_eq!(&disk_exp[0x40..0x51], b"Wine builtin DLL\0");
    let e_lfanew = u32::from_le_bytes([disk_exp[0x3C], disk_exp[0x3D], disk_exp[0x3E], disk_exp[0x3F]]);
    assert_eq!(e_lfanew, 0x78);

    // Verify `.text` bytes on disk match mapped memory `.text` bit-for-bit.
    let mem_base = core::ptr::with_exposed_provenance::<u8>(
        usize::try_from(exp_img.handle.0).unwrap_or(0),
    );
    // SAFETY: `exp_img` lives for the duration of this test.
    let mem_text = unsafe { core::slice::from_raw_parts(mem_base.add(0x2000), 0x1000) };
    assert_eq!(&disk_exp[0x2000..0x3000], mem_text);
}

#[test]
fn prefix_materializer_flat_legacy_creates_zero_files() {
    let pid = crate::platform::syscall::sys_getpid();
    let root_str = format!("/tmp/win64_flat_legacy_test_{pid}");
    let fs = HostFilesystem::new(root_str.as_bytes());
    assert_eq!(materialize_thin_prefix_layout(&fs), Ok(()));
    assert_eq!(materialize_builtin_pe_on_disk(&fs, "ntdll.dll", b"MZ", 1), Ok(()));
    assert_eq!(sync_windows_ui_font_aliases(&fs), 0);
    let probe = format!("{root_str}/drive_c/windows/system32/ntdll.dll");
    assert!(sys_openat(FileDescriptor::AT_FDCWD, &push_nul(probe.as_bytes()), O_RDONLY | O_CLOEXEC, 0).is_err());
}
