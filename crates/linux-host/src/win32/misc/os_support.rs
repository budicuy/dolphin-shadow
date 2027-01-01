// Copyright (c) budicuy by dolphin developer 2026
//! DLL pendukung OS: `version`, `setupapi` (base), `normaliz`, `dbghelp`, `powrprof`, `wlanapi`, `iphlpapi`, `wldap32`.

extern crate alloc;

use crate::win32::advapi32::registry_store::*;
pub use crate::win32::handles::{
    BUILTIN_DBGHELP_HANDLE, BUILTIN_IPHLPAPI_HANDLE, BUILTIN_NORMALIZ_HANDLE,
    BUILTIN_POWRPROF_HANDLE, BUILTIN_WLANAPI_HANDLE, BUILTIN_WLDAP32_HANDLE,
};

// --- `version.dll` (+6) & `setupapi.dll` (+6) ---

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn push_version_node(
    out: &mut alloc::vec::Vec<u8>,
    key: &str,
    w_type: u16,
    value: &[u8],
    value_len_field: u16,
    children: impl FnOnce(&mut alloc::vec::Vec<u8>),
) {
    let start = out.len();
    out.extend_from_slice(&0u16.to_le_bytes()); // wLength (patched at end)
    out.extend_from_slice(&value_len_field.to_le_bytes()); // wValueLength
    out.extend_from_slice(&w_type.to_le_bytes()); // wType
    for unit in key.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(value);
    if !value.is_empty() {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }
    children(out);
    let total = u16::try_from(out.len().saturating_sub(start)).unwrap_or(u16::MAX);
    out[start..start + 2].copy_from_slice(&total.to_le_bytes());
}

fn synthetic_system_rt_version_bytes() -> alloc::vec::Vec<u8> {
    // `VS_VERSIONINFO` lengkap (10.0.19045.5131, Windows 10 22H2) berisi:
    // - `VS_FIXEDFILEINFO` (52 byte, root `\\`)
    // - `VarFileInfo\\Translation` (`0x0409`, `0x04B0` — en-US UTF-16LE)
    // - `StringFileInfo\\040904B0` (`FileVersion`, `ProductVersion`, `CompanyName`, dll.)
    let mut ffi = [0u8; 52];
    ffi[0..4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    ffi[4..8].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    ffi[8..12].copy_from_slice(&(10u32 << 16).to_le_bytes()); // dwFileVersionMS
    ffi[12..16].copy_from_slice(&((19045u32 << 16) | 5131u32).to_le_bytes()); // dwFileVersionLS
    ffi[16..20].copy_from_slice(&(10u32 << 16).to_le_bytes()); // dwProductVersionMS
    ffi[20..24].copy_from_slice(&((19045u32 << 16) | 5131u32).to_le_bytes()); // dwProductVersionLS
    ffi[24..28].copy_from_slice(&0x3Fu32.to_le_bytes()); // dwFileFlagsMask
    ffi[28..32].copy_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    ffi[32..36].copy_from_slice(&0x0004_0004u32.to_le_bytes()); // dwFileOS = VOS_NT_WINDOWS32
    ffi[36..40].copy_from_slice(&0x0000_0002u32.to_le_bytes()); // dwFileType = VFT_DLL

    let mut out = alloc::vec::Vec::with_capacity(512);
    push_version_node(&mut out, "VS_VERSION_INFO", 0, &ffi, 52, |root| {
        push_version_node(root, "StringFileInfo", 1, &[], 0, |sfi| {
            push_version_node(sfi, "040904B0", 1, &[], 0, |tbl| {
                for &(k, v) in &[
                    ("CompanyName", "Microsoft Corporation"),
                    ("FileDescription", "Windows NT System Library"),
                    ("FileVersion", "10.0.19045.5131"),
                    ("ProductName", "Microsoft Windows Operating System"),
                    ("ProductVersion", "10.0.19045.5131"),
                ] {
                    let mut wval = alloc::vec::Vec::with_capacity((v.len() + 1) * 2);
                    for u in v.encode_utf16() {
                        wval.extend_from_slice(&u.to_le_bytes());
                    }
                    wval.extend_from_slice(&0u16.to_le_bytes());
                    let wchars = u16::try_from(wval.len() / 2).unwrap_or(0);
                    push_version_node(tbl, k, 1, &wval, wchars, |_| {});
                }
            });
        });
        push_version_node(root, "VarFileInfo", 1, &[], 0, |vfi| {
            // `0x0409` (en-US) + `0x04B0` (1200 Unicode)
            let trans: [u8; 4] = [0x09, 0x04, 0xB0, 0x04];
            push_version_node(vfi, "Translation", 0, &trans, 4, |_| {});
        });
    });
    let _ = align4(0);
    out
}

fn is_windows_system_binary_path(win_path: &str) -> bool {
    let mut lower = alloc::vec::Vec::with_capacity(win_path.len());
    for &b in win_path.as_bytes() {
        lower.push(if b == b'/' { b'\\' } else { b.to_ascii_lowercase() });
    }
    let s = core::str::from_utf8(&lower).unwrap_or("");
    s.contains(r"\windows\system32\")
        || s.contains(r"\windows\syswow64\")
        || matches!(s, "ntoskrnl.exe" | "ntdll.dll" | "kernel32.dll" | "kernelbase.dll")
}

fn extract_pe_rt_version_bytes(win_path: &str) -> Option<alloc::vec::Vec<u8>> {
    let parsed = (|| -> Option<alloc::vec::Vec<u8>> {
        let host_path = crate::win32::kernel32::with_runtime(|state| {
            state.module_loader.filesystem().resolve_existing_path(win_path).ok()
        })
        .flatten()?;
        let fd = crate::platform::syscall::sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &host_path,
            crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
            0,
        )
        .ok()?;
        let file_size = usize::try_from(crate::platform::syscall::sys_fstat_size(fd).ok()?).ok()?;
        let Some(map_len) = core::num::NonZeroUsize::new(file_size) else {
            let _ = crate::platform::syscall::sys_close(fd);
            return None;
        };
        let map_ptr = match crate::platform::syscall::sys_mmap(
            None,
            map_len,
            crate::platform::syscall::PROT_READ,
            crate::platform::syscall::MAP_PRIVATE,
            Some(fd),
            0,
        ) {
            Ok(p) => p,
            Err(_) => {
                let _ = crate::platform::syscall::sys_close(fd);
                return None;
            }
        };
        let _ = crate::platform::syscall::sys_close(fd);
        // SAFETY: `map_ptr` baru dipetakan read-only sepanjang `file_size` byte dan di-`munmap` sebelum keluar.
        let file_bytes = unsafe { core::slice::from_raw_parts(map_ptr.as_ptr(), file_size) };
        let res = parse_rt_version_from_pe_bytes(file_bytes);
        let _ = crate::platform::syscall::sys_munmap(map_ptr, map_len);
        res
    })();
    if parsed.is_some() {
        return parsed;
    }
    if is_windows_system_binary_path(win_path) {
        return Some(synthetic_system_rt_version_bytes());
    }
    None
}

fn parse_rt_version_from_pe_bytes(file_bytes: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let pe = portable_executable::PortableExecutable::parse(file_bytes).ok()?;
    let res_dir = pe.data_directory(2)?;
    if res_dir.virtual_address.as_u32() == 0 || res_dir.size == 0 {
        return None;
    }
    let rsrc_off = pe.rva_to_file_offset(res_dir.virtual_address).ok()?.as_usize();
    let rsrc_len = usize::try_from(res_dir.size).ok()?;
    let rsrc = file_bytes.get(rsrc_off..rsrc_off.checked_add(rsrc_len)?)?;
    // Level 1: RT_VERSION (16)
    let find_first_or_id = |dir_off: usize, want_id: Option<u32>| -> Option<u32> {
        let named = usize::from(read_u16_le(rsrc, dir_off.checked_add(12)?)?);
        let id_cnt = usize::from(read_u16_le(rsrc, dir_off.checked_add(14)?)?);
        let total = named.checked_add(id_cnt)?;
        for i in 0..total {
            let e_off = dir_off.checked_add(16)?.checked_add(i.checked_mul(8)?)?;
            let id = read_u32_le(rsrc, e_off)?;
            let target = read_u32_le(rsrc, e_off.checked_add(4)?)?;
            if let Some(w) = want_id {
                if id == w {
                    return Some(target);
                }
            } else {
                return Some(target);
            }
        }
        None
    };
    let ver_type_target = find_first_or_id(0, Some(16))?;
    if (ver_type_target & 0x8000_0000) == 0 {
        return None;
    }
    let name_target = find_first_or_id(usize::try_from(ver_type_target & 0x7FFF_FFFF).ok()?, Some(1))
        .or_else(|| find_first_or_id(usize::try_from(ver_type_target & 0x7FFF_FFFF).ok()?, None))?;
    if (name_target & 0x8000_0000) == 0 {
        return None;
    }
    let lang_target = find_first_or_id(usize::try_from(name_target & 0x7FFF_FFFF).ok()?, None)?;
    if (lang_target & 0x8000_0000) != 0 {
        return None;
    }
    let data_entry_off = usize::try_from(lang_target).ok()?;
    let data_rva = read_u32_le(rsrc, data_entry_off)?;
    let data_sz = usize::try_from(read_u32_le(rsrc, data_entry_off.checked_add(4)?)?).ok()?;
    let data_off = pe
        .rva_to_file_offset(portable_executable::RelativeVirtualAddress::new(data_rva))
        .ok()?
        .as_usize();
    let payload = file_bytes.get(data_off..data_off.checked_add(data_sz)?)?;
    Some(payload.to_vec())
}

fn read_ansi_c_str(ptr: *const u8) -> Option<alloc::string::String> {
    if ptr.is_null() {
        return None;
    }
    let mut out = alloc::vec::Vec::new();
    for i in 0..512usize {
        // SAFETY: Pemanggil Win64 menjamin string ANSI null-terminated valid.
        let b = unsafe { ptr.add(i).read_unaligned() };
        if b == 0 {
            break;
        }
        out.push(b);
    }
    alloc::string::String::from_utf8(out).ok()
}

extern "win64" fn ver_get_file_version_info_size_w(
    filename: *const u16,
    handle_out: *mut u32,
) -> u32 {
    if !handle_out.is_null() {
        // SAFETY: `handle_out` writable 4 byte bila non-null.
        unsafe { handle_out.write_unaligned(0) };
    }
    let Some(name_bytes) = (!filename.is_null())
        .then(|| crate::win32::kernel32::read_wide_c_str(filename))
        .flatten()
    else {
        crate::win32::kernel32::set_last_error_code_inner(2);
        return 0;
    };
    let name = core::str::from_utf8(&name_bytes).unwrap_or("");
    let sz = extract_pe_rt_version_bytes(name)
        .and_then(|v| u32::try_from(v.len()).ok())
        .unwrap_or(0);
    if sz == 0 {
        crate::win32::kernel32::set_last_error_code_inner(1813); // ERROR_RESOURCE_TYPE_NOT_FOUND
    } else {
        crate::win32::kernel32::set_last_error_code_inner(0);
    }
    crate::win32::kernel32::trace_named_call("version.dll", "GetFileVersionInfoSizeW", u64::from(sz));
    sz
}

extern "win64" fn ver_get_file_version_info_size_a(
    filename: *const u8,
    handle_out: *mut u32,
) -> u32 {
    if !handle_out.is_null() {
        // SAFETY: `handle_out` writable 4 byte bila non-null.
        unsafe { handle_out.write_unaligned(0) };
    }
    let Some(name) = read_ansi_c_str(filename) else {
        crate::win32::kernel32::set_last_error_code_inner(2);
        return 0;
    };
    let sz = extract_pe_rt_version_bytes(&name)
        .and_then(|v| u32::try_from(v.len()).ok())
        .unwrap_or(0);
    {
        let mut msg = crate::win32::kernel32::StackWriter::new();
        let _ = core::fmt::Write::write_fmt(
            &mut msg,
            format_args!("[VER] GetFileVersionInfoSizeA(\"{name}\") -> {sz}\n"),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
            msg.as_bytes(),
        );
    }
    if sz == 0 {
        crate::win32::kernel32::set_last_error_code_inner(1813);
    } else {
        crate::win32::kernel32::set_last_error_code_inner(0);
    }
    crate::win32::kernel32::trace_named_call("version.dll", "GetFileVersionInfoSizeA", u64::from(sz));
    sz
}

extern "win64" fn ver_get_file_version_info_w(
    filename: *const u16,
    _handle: u32,
    len: u32,
    data_out: *mut u8,
) -> i32 {
    if filename.is_null() || data_out.is_null() || len == 0 {
        return 0;
    }
    let Some(name_bytes) = crate::win32::kernel32::read_wide_c_str(filename) else {
        return 0;
    };
    let name = core::str::from_utf8(&name_bytes).unwrap_or("");
    let Some(ver_bytes) = extract_pe_rt_version_bytes(name) else {
        crate::win32::kernel32::set_last_error_code_inner(1813);
        return 0;
    };
    let n = ver_bytes.len().min(usize::try_from(len).unwrap_or(0));
    // SAFETY: `data_out` writable sepanjang `len >= n`.
    unsafe { core::ptr::copy_nonoverlapping(ver_bytes.as_ptr(), data_out, n) };
    crate::win32::kernel32::set_last_error_code_inner(0);
    crate::win32::kernel32::trace_named_call("version.dll", "GetFileVersionInfoW", 1);
    1
}

extern "win64" fn ver_get_file_version_info_a(
    filename: *const u8,
    _handle: u32,
    len: u32,
    data_out: *mut u8,
) -> i32 {
    if filename.is_null() || data_out.is_null() || len == 0 {
        return 0;
    }
    let Some(name) = read_ansi_c_str(filename) else {
        return 0;
    };
    let Some(ver_bytes) = extract_pe_rt_version_bytes(&name) else {
        crate::win32::kernel32::set_last_error_code_inner(1813);
        return 0;
    };
    let n = ver_bytes.len().min(usize::try_from(len).unwrap_or(0));
    // SAFETY: `data_out` writable sepanjang `len >= n`.
    unsafe { core::ptr::copy_nonoverlapping(ver_bytes.as_ptr(), data_out, n) };
    crate::win32::kernel32::set_last_error_code_inner(0);
    crate::win32::kernel32::trace_named_call("version.dll", "GetFileVersionInfoA", 1);
    1
}

fn ver_query_root(block: *const u8, out_ptr: *mut u64, out_len: *mut u32) -> i32 {
    if block.is_null() || out_ptr.is_null() {
        return 0;
    }
    // SAFETY: Header `VS_VERSIONINFO` menyimpan `wLength` (u16 LE) di offset 0.
    let w_len = usize::from(unsafe { block.cast::<u16>().read_unaligned() });
    if !(64..=65536).contains(&w_len) {
        return 0;
    }
    // SAFETY: Pemanggil `VerQueryValue` menjamin `block` valid sepanjang `wLength`.
    let slice = unsafe { core::slice::from_raw_parts(block, w_len) };
    let sig = [0xBDu8, 0x04, 0xEF, 0xFE];
    let Some(pos) = slice.windows(4).position(|w| w == sig) else {
        return 0;
    };
    if pos.saturating_add(52) > slice.len() {
        return 0;
    }
    // SAFETY: `pos + 52 <= slice.len()`.
    let ffi_addr = unsafe { block.add(pos) }.addr();
    // SAFETY: `out_ptr` dan `out_len` valid sesuai kontrak Win64.
    unsafe {
        out_ptr.write_unaligned(u64::try_from(ffi_addr).unwrap_or(0));
        if !out_len.is_null() {
            out_len.write_unaligned(52);
        }
    }
    1
}

fn parse_ver_node_header(slice: &[u8], off: usize) -> Option<(usize, usize, usize, usize, alloc::string::String, usize)> {
    let w_len = usize::from(read_u16_le(slice, off)?);
    let w_val_len = usize::from(read_u16_le(slice, off.checked_add(2)?)?);
    let w_type = usize::from(read_u16_le(slice, off.checked_add(4)?)?);
    if w_len < 6 {
        return None;
    }
    let end = off.checked_add(w_len)?.min(slice.len());
    let mut cur = off.checked_add(6)?;
    let mut key_u16 = alloc::vec::Vec::new();
    while cur.checked_add(2)? <= end {
        let ch = read_u16_le(slice, cur)?;
        cur = cur.checked_add(2)?;
        if ch == 0 {
            break;
        }
        key_u16.push(ch);
    }
    let val_off = align4(cur);
    let val_bytes = if w_type == 1 {
        w_val_len.checked_mul(2)?
    } else {
        w_val_len
    };
    let children_off = align4(val_off.checked_add(val_bytes)?).min(end);
    let key = alloc::string::String::from_utf16_lossy(&key_u16);
    Some((end, val_off, val_bytes, w_val_len, key, children_off))
}

fn ver_query_sub_block(block: *const u8, sub_block: &str, out_ptr: *mut u64, out_len: *mut u32) -> i32 {
    if block.is_null() || out_ptr.is_null() {
        return 0;
    }
    if sub_block == "\\" {
        return ver_query_root(block, out_ptr, out_len);
    }
    let trimmed = sub_block.trim_start_matches('\\');
    if trimmed.is_empty() {
        return ver_query_root(block, out_ptr, out_len);
    }
    // SAFETY: Header `VS_VERSIONINFO` menyimpan `wLength` (u16 LE) di offset 0.
    let w_len = usize::from(unsafe { block.cast::<u16>().read_unaligned() });
    if !(64..=65536).contains(&w_len) {
        return 0;
    }
    // SAFETY: Pemanggil `VerQueryValue` menjamin `block` valid sepanjang `wLength`.
    let slice = unsafe { core::slice::from_raw_parts(block, w_len) };
    let parts: alloc::vec::Vec<&str> = trimmed.split('\\').filter(|s| !s.is_empty()).collect();
    let Some((root_end, _, _, _, _, mut child_off)) = parse_ver_node_header(slice, 0) else {
        return 0;
    };
    let mut cur_end = root_end;
    for (depth, want) in parts.iter().enumerate() {
        let mut found = None;
        let mut off = align4(child_off);
        while off < cur_end {
            let Some((n_end, val_off, val_bytes, w_val_len, key, next_children)) =
                parse_ver_node_header(slice, off)
            else {
                break;
            };
            if n_end <= off {
                break;
            }
            if key.eq_ignore_ascii_case(want) {
                found = Some((n_end, val_off, val_bytes, w_val_len, next_children));
                break;
            }
            off = align4(n_end);
        }
        let Some((n_end, val_off, val_bytes, w_val_len, next_children)) = found else {
            if !out_len.is_null() {
                // SAFETY: `out_len` writable 4 byte bila non-null.
                unsafe { out_len.write_unaligned(0) };
            }
            return 0;
        };
        if depth + 1 == parts.len() {
            if val_off.saturating_add(val_bytes) > slice.len() {
                return 0;
            }
            // SAFETY: `val_off <= slice.len()`.
            let addr = unsafe { block.add(val_off) }.addr();
            // SAFETY: `out_ptr` dan `out_len` valid sesuai kontrak Win64.
            unsafe {
                out_ptr.write_unaligned(u64::try_from(addr).unwrap_or(0));
                if !out_len.is_null() {
                    out_len.write_unaligned(u32::try_from(w_val_len).unwrap_or(0));
                }
            }
            return 1;
        }
        cur_end = n_end;
        child_off = next_children;
    }
    0
}

extern "win64" fn ver_query_value_w(
    block: *const u8,
    sub_block: *const u16,
    out_ptr: *mut u64,
    out_len: *mut u32,
) -> i32 {
    if let Some(sb) = (!sub_block.is_null())
        .then(|| crate::win32::kernel32::read_wide_c_str(sub_block))
        .flatten()
        && let Ok(s) = core::str::from_utf8(&sb)
    {
        return ver_query_sub_block(block, s, out_ptr, out_len);
    }
    if !out_len.is_null() {
        // SAFETY: `out_len` writable 4 byte bila non-null.
        unsafe { out_len.write_unaligned(0) };
    }
    0
}

extern "win64" fn ver_query_value_a(
    block: *const u8,
    sub_block: *const u8,
    out_ptr: *mut u64,
    out_len: *mut u32,
) -> i32 {
    if let Some(sb) = read_ansi_c_str(sub_block) {
        return ver_query_sub_block(block, &sb, out_ptr, out_len);
    }
    if !out_len.is_null() {
        // SAFETY: `out_len` writable 4 byte bila non-null.
        unsafe { out_len.write_unaligned(0) };
    }
    0
}

extern "win64" fn os_stub_zero() -> u64 {
    0
}

/// resolve_version_ext_symbol - Resolver tambahan `version.dll` Wave 3A.
pub fn resolve_version_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "GetFileVersionInfoSizeW" | "GetFileVersionInfoSizeExW" => {
            (ver_get_file_version_info_size_w as *const ()).addr()
        }
        "GetFileVersionInfoSizeA" => (ver_get_file_version_info_size_a as *const ()).addr(),
        "GetFileVersionInfoW" | "GetFileVersionInfoExW" => {
            (ver_get_file_version_info_w as *const ()).addr()
        }
        "GetFileVersionInfoA" => (ver_get_file_version_info_a as *const ()).addr(),
        "VerQueryValueW" => (ver_query_value_w as *const ()).addr(),
        "VerQueryValueA" => (ver_query_value_a as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

extern "win64" fn setupapi_destroy_list(_list: u64) -> i32 {
    1
}

define_traced_stub!(setup_stub_enum_info, "setupapi.dll", "SetupDiEnumDeviceInfo", StubReturnKind::Win32Error(259));
extern "win64" fn setup_stub_class_a(
    _class_guid: u64,
    _enumerator: u64,
    _hwnd_parent: u64,
    _flags: u32,
) -> u64 {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = crate::runtime::traced_stub::log_traced_stub_once(
        "setupapi.dll",
        "SetupDiGetClassDevsA",
        u64::MAX,
        &SEEN,
    );
    u64::MAX
}
define_traced_stub!(setup_stub_inst_id_a, "setupapi.dll", "SetupDiGetDeviceInstanceIdA", StubReturnKind::Win32Error(122));
define_traced_stub!(setup_stub_inst_id_w, "setupapi.dll", "SetupDiGetDeviceInstanceIdW", StubReturnKind::Win32Error(122));
define_traced_stub!(setup_stub_prop_a, "setupapi.dll", "SetupDiGetDeviceRegistryPropertyA", StubReturnKind::Win32Error(13));
define_traced_stub!(setup_stub_prop_w, "setupapi.dll", "SetupDiGetDeviceRegistryPropertyW", StubReturnKind::Win32Error(13));

/// resolve_setupapi_ext_symbol - Resolver tambahan `setupapi.dll` Wave 3A.
pub fn resolve_setupapi_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "SetupDiDestroyDeviceInfoList" => (setupapi_destroy_list as *const ()).addr(),
        "SetupDiEnumDeviceInfo" => (setup_stub_enum_info as *const ()).addr(),
        "SetupDiGetClassDevsA" | "SetupDiGetClassDevsExW" => (setup_stub_class_a as *const ()).addr(),
        "SetupDiCreateDeviceInterfaceW"
        | "SetupDiDeleteDeviceInfo"
        | "SetupDiGetDeviceInterfaceDetailA"
        | "SetupDiOpenDeviceInterfaceRegKey"
        | "SetupGetInfDriverStoreLocationW" => (os_stub_zero as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdA" => (setup_stub_inst_id_a as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdW" => (setup_stub_inst_id_w as *const ()).addr(),
        "SetupDiGetDeviceRegistryPropertyA" => (setup_stub_prop_a as *const ()).addr(),
        "SetupDiGetDeviceRegistryPropertyW" => (setup_stub_prop_w as *const ()).addr(),
        "CM_Get_DevNode_Status"
        | "CM_Get_Device_IDW"
        | "CM_Get_Device_ID_ListW"
        | "CM_Get_Device_ID_List_SizeW" => {
            return crate::win32::misc::cfgmgr32::resolve_cfgmgr32_symbol(SymbolLookup::Name(name));
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `normaliz.dll` (2) ---

pub(crate) extern "win64" fn normaliz_idn_copy(
    _flags: u32,
    src: *const u16,
    cch_src: i32,
    dst: *mut u16,
    cch_dst: i32,
) -> i32 {
    if src.is_null() {
        return 0;
    }
    let mut len = 0usize;
    if cch_src < 0 {
        while len < 512 {
            // SAFETY: String UTF-16LE null-terminated.
            if unsafe { src.add(len).read_unaligned() } == 0 {
                break;
            }
            len += 1;
        }
        len += 1;
    } else {
        len = usize::try_from(cch_src).unwrap_or(0);
    }
    let needed = i32::try_from(len).unwrap_or(0);
    if dst.is_null() || cch_dst == 0 {
        return needed;
    }
    let n = len.min(usize::try_from(cch_dst.max(0)).unwrap_or(0));
    for i in 0..n {
        // SAFETY: `i < n <= cch_dst`.
        unsafe { dst.add(i).write_unaligned(src.add(i).read_unaligned()) };
    }
    i32::try_from(n).unwrap_or(0)
}

/// resolve_normaliz_symbol - Resolver modul builtin `normaliz.dll`.
pub fn resolve_normaliz_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("IdnToAscii" | "IdnToUnicode") = lookup else {
        return None;
    };
    let addr = (normaliz_idn_copy as *const ()).addr();
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

pub use super::os_support_dbghelp::{resolve_dbghelp_ext_symbol, resolve_dbghelp_symbol};

extern "win64" fn pwr_call_nt_power_information(
    level: u32,
    _in_buf: *const u8,
    _in_len: u32,
    out_buf: *mut u8,
    out_len: u32,
) -> u32 {
    if level == 11 {
        let cpus = usize::try_from(crate::platform::hw_info::logical_cpu_count().max(1)).unwrap_or(1);
        let entry_sz = 24usize;
        if out_buf.is_null() || out_len == 0 {
            return 0xC000_000D;
        }
        if usize::try_from(out_len).unwrap_or(0) / entry_sz < cpus {
            return 0xC000_0023;
        }
        for i in 0..cpus {
            // SAFETY: `out_buf` writable untuk `cpus * 24` byte.
            unsafe {
                let p = out_buf.add(i * entry_sz);
                p.cast::<u32>().write_unaligned(u32::try_from(i).unwrap_or(0));
                p.add(4).cast::<u32>().write_unaligned(3000);
                p.add(8).cast::<u32>().write_unaligned(3000);
                p.add(12).cast::<u32>().write_unaligned(3000);
                p.add(16).cast::<u32>().write_unaligned(1);
                p.add(20).cast::<u32>().write_unaligned(0);
            }
        }
        return 0;
    }
    0xC000_0002
}

/// `PowerDeterminePlatformRoleEx` — mengembalikan `PlatformRoleDesktop` (`1`).
extern "win64" fn pwr_determine_platform_role_ex(_version: u32) -> u32 {
    1
}

/// `PowerReadACValue` / `PowerReadDCValue` — belum tersedia di Linux host (`ERROR_FILE_NOT_FOUND`).
extern "win64" fn pwr_read_value_missing() -> u32 {
    2
}

/// resolve_powrprof_symbol - Resolver modul builtin `powrprof.dll`.
pub fn resolve_powrprof_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CallNtPowerInformation" => (pwr_call_nt_power_information as *const ()).addr(),
        "PowerGetActiveScheme" | "PowerReadFriendlyName" => (os_stub_zero as *const ()).addr(),
        "PowerDeterminePlatformRoleEx" => (pwr_determine_platform_role_ex as *const ()).addr(),
        "PowerReadACValue" | "PowerReadDCValue" => (pwr_read_value_missing as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

extern "win64" fn wlan_ret_not_impl() -> u32 {
    120 // ERROR_CALL_NOT_IMPLEMENTED (dikembalikan langsung di `rax` oleh kontrak WLAN API)
}
define_traced_stub!(wlan_stub_close, "wlanapi.dll", "WlanCloseHandle", StubReturnKind::Zero);
define_traced_stub!(wlan_stub_free, "wlanapi.dll", "WlanFreeMemory", StubReturnKind::Zero);

/// resolve_wlanapi_symbol - Resolver modul builtin `wlanapi.dll`.
pub fn resolve_wlanapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "WlanCloseHandle" => (wlan_stub_close as *const ()).addr(),
        "WlanFreeMemory" => (wlan_stub_free as *const ()).addr(),
        "WlanEnumInterfaces"
        | "WlanGetAvailableNetworkList"
        | "WlanGetNetworkBssList"
        | "WlanOpenHandle" => (wlan_ret_not_impl as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// SockAddrInLayout - Layout ABI `SOCKADDR_IN` IPv4 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct SockAddrInLayout {
    pub(super) sin_family: u16,
    pub(super) sin_port: u16,
    pub(super) sin_addr: [u8; 4],
    pub(super) sin_zero: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<SockAddrInLayout>() == 16);

pub use super::os_support_net::*;
