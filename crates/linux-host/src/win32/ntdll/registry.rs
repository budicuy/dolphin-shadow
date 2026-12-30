// Copyright (c) budicuy by dolphin developer 2026
//! API Registry NT terpadu (`NtOpenKey`, `NtOpenKeyEx`, `NtCreateKey`, `NtDeleteKey`, `NtQueryKey`, `NtEnumerateKey`, `NtQueryValueKey`, `NtSetValueKey`).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::Handle;
use windows_runtime::core::unicode::{utf16le_to_utf8, utf8_to_utf16le};

use crate::runtime::process_manager::UnicodeStringLayout;
use crate::win32::advapi32::registry_store;
use crate::win32::ntdll::{STATUS_INVALID_HANDLE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, trace_named_call};

const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_NO_MORE_ENTRIES: u32 = 0x8000_001A;
const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

#[repr(C)]
struct ObjectAttributes64 {
    length: u32,
    pad0: u32,
    root_directory: u64,
    object_name: u64,
    attributes: u32,
    pad1: u32,
    security_descriptor: u64,
    security_qos: u64,
}

const _: () = assert!(core::mem::size_of::<ObjectAttributes64>() == 48);

pub(crate) fn read_unicode_string_utf8(ustr_ptr: u64) -> Option<String> {
    if ustr_ptr == 0 {
        return None;
    }
    let ptr = core::ptr::with_exposed_provenance::<UnicodeStringLayout>(
        usize::try_from(ustr_ptr).ok()?,
    );
    // SAFETY: Pemanggil `OBJECT_ATTRIBUTES`/`NtQueryValueKey` menjamin pointer `UNICODE_STRING` valid.
    let ustr = unsafe { ptr.read_unaligned() };
    if ustr.buffer == 0 || ustr.length == 0 {
        return Some(String::new());
    }
    let words = usize::from(ustr.length) / 2;
    let buf_ptr = core::ptr::with_exposed_provenance::<u16>(
        usize::try_from(ustr.buffer).ok()?,
    );
    // SAFETY: `ustr.buffer` valid sepanjang `ustr.length` byte.
    let slice = unsafe { core::slice::from_raw_parts(buf_ptr, words) };
    let bytes = utf16le_to_utf8(slice);
    String::from_utf8(bytes.to_vec()).ok()
}

pub(crate) fn read_object_attributes_path(obj_attr: *const u8) -> Option<(u64, String)> {
    if obj_attr.is_null() {
        return None;
    }
    // SAFETY: `OBJECT_ATTRIBUTES` Windows x64 berukuran 48 byte.
    let oa = unsafe { obj_attr.cast::<ObjectAttributes64>().read_unaligned() };
    if oa.length < 24 || oa.object_name == 0 {
        return None;
    }
    let name = read_unicode_string_utf8(oa.object_name)?;
    Some((oa.root_directory, name))
}

fn translate_nt_reg_path(root_handle: u64, raw_name: &str) -> Option<Vec<u8>> {
    let mut base = if root_handle != 0 {
        let key_id = crate::win32::kernel32::with_active_runtime(|state| {
            match state.handles.get(Handle(root_handle))? {
                HandleEntry::RegistryKey(id) => Some(id),
                _ => None,
            }
        })
        .flatten()?;
        registry_store::nt_reg_path_for_id(key_id)?
    } else {
        Vec::new()
    };

    let trimmed = raw_name.trim_matches(['\\', '/']);
    if !base.is_empty() {
        if !trimmed.is_empty() {
            base.push(b'\\');
            for b in trimmed.bytes() {
                base.push(if b == b'/' { b'\\' } else { b.to_ascii_lowercase() });
            }
        }
        return Some(base);
    }

    let lower: Vec<u8> = raw_name
        .bytes()
        .map(|b| if b == b'/' { b'\\' } else { b.to_ascii_lowercase() })
        .collect();
    let lower_s = core::str::from_utf8(&lower).ok()?;
    let mapped = if let Some(rest) = lower_s.strip_prefix(r"\registry\machine") {
        let mut out = b"hklm".to_vec();
        let rest_trim = rest.trim_start_matches('\\');
        if !rest_trim.is_empty() {
            out.push(b'\\');
            out.extend_from_slice(rest_trim.as_bytes());
        }
        out
    } else {
        let rest = lower_s.strip_prefix(r"\registry\user")?;
        let mut out = b"hkcu".to_vec();
        let rest_trim = rest.trim_start_matches('\\');
        if !rest_trim.is_empty() {
            out.push(b'\\');
            out.extend_from_slice(rest_trim.as_bytes());
        }
        out
    };
    Some(mapped)
}

/// format_nt_object_name_for_key_id - Mengembalikan nama objek NT `\Registry\...` untuk `NtQueryObject(1)`.
pub(crate) fn format_nt_object_name_for_key_id(key_id: u64) -> Option<String> {
    let path = registry_store::nt_reg_path_for_id(key_id)?;
    let s = core::str::from_utf8(&path).ok()?;
    if let Some(rest) = s.strip_prefix("hklm") {
        let mut out = String::from(r"\Registry\Machine");
        out.push_str(rest);
        Some(out)
    } else if let Some(rest) = s.strip_prefix("hkcu") {
        let mut out = String::from(r"\Registry\User");
        out.push_str(rest);
        Some(out)
    } else {
        let mut out = String::from(r"\Registry\");
        out.push_str(s);
        Some(out)
    }
}

fn open_or_create_key_inner(
    key_handle_out: *mut u64,
    obj_attr: *const u8,
    create: bool,
    disposition: *mut u32,
) -> u32 {
    if !key_handle_out.is_null() {
        // SAFETY: `key_handle_out` writable 8 byte bila non-null.
        unsafe { key_handle_out.write_unaligned(0) };
    }
    if key_handle_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((root_h, raw_name)) = read_object_attributes_path(obj_attr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let Some(path_lower) = translate_nt_reg_path(root_h, &raw_name) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let Some((key_id, created)) = registry_store::nt_reg_open_or_create(&path_lower, create) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let win_handle = crate::win32::kernel32::with_active_runtime(|state| {
        state.handles.insert(HandleEntry::RegistryKey(key_id))
    })
    .flatten();
    let Some(h) = win_handle else {
        return STATUS_INVALID_HANDLE;
    };
    // SAFETY: `key_handle_out` dan `disposition` telah divalidasi.
    unsafe {
        key_handle_out.write_unaligned(h.0);
        if !disposition.is_null() {
            disposition.write_unaligned(if created { 1 } else { 2 });
        }
    }
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_open_key(
    key_handle_out: *mut u64,
    _access: u32,
    obj_attr: *const u8,
) -> u32 {
    let status = open_or_create_key_inner(key_handle_out, obj_attr, false, core::ptr::null_mut());
    trace_named_call("ntdll.dll", "NtOpenKey", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_open_key_ex_impl(
    key_handle_out: *mut u64,
    _access: u32,
    obj_attr: *const u8,
    _open_options: u32,
) -> u32 {
    let status = open_or_create_key_inner(key_handle_out, obj_attr, false, core::ptr::null_mut());
    trace_named_call("ntdll.dll", "NtOpenKeyEx", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_create_key_impl(
    key_handle_out: *mut u64,
    _access: u32,
    obj_attr: *const u8,
    _title_index: u32,
    _class: *const u8,
    _create_options: u32,
    disposition: *mut u32,
) -> u32 {
    let status = open_or_create_key_inner(key_handle_out, obj_attr, true, disposition);
    trace_named_call("ntdll.dll", "NtCreateKey", u64::from(status));
    status
}

fn lookup_key_id(handle: u64) -> Option<u64> {
    crate::win32::kernel32::with_active_runtime(|state| {
        match state.handles.get(Handle(handle))? {
            HandleEntry::RegistryKey(id) => Some(id),
            _ => None,
        }
    })
    .flatten()
}

pub(crate) extern "win64" fn ntdll_nt_delete_key_impl(key_handle: u64) -> u32 {
    let Some(key_id) = lookup_key_id(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    registry_store::nt_reg_delete_key(key_id);
    trace_named_call("ntdll.dll", "NtDeleteKey", u64::from(STATUS_SUCCESS));
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_query_key_impl(
    key_handle: u64,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    if !ret_len.is_null() {
        // SAFETY: `ret_len` writable 4 byte bila non-null.
        unsafe { ret_len.write_unaligned(0) };
    }
    let Some(key_id) = lookup_key_id(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some((subkeys, values)) = registry_store::nt_reg_query_key_counts(key_id) else {
        return STATUS_INVALID_HANDLE;
    };
    // Support KeyBasicInformation (0), KeyFullInformation (2).
    let status = match info_class {
        0 => {
            let needed = 24u32;
            if !ret_len.is_null() {
                // SAFETY: `ret_len` non-null writable 4 byte.
                unsafe { ret_len.write_unaligned(needed) };
            }
            if info_buf.is_null() || info_len < needed {
                STATUS_BUFFER_TOO_SMALL
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 24`.
                unsafe { core::ptr::write_bytes(info_buf, 0, 24) };
                STATUS_SUCCESS
            }
        }
        2 => {
            let needed = 44u32;
            if !ret_len.is_null() {
                // SAFETY: `ret_len` non-null writable 4 byte.
                unsafe { ret_len.write_unaligned(needed) };
            }
            if info_buf.is_null() || info_len < needed {
                STATUS_BUFFER_TOO_SMALL
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 44`.
                unsafe {
                    core::ptr::write_bytes(info_buf, 0, 44);
                    info_buf.add(20).cast::<u32>().write_unaligned(subkeys);
                    info_buf.add(32).cast::<u32>().write_unaligned(values);
                }
                STATUS_SUCCESS
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    };
    trace_named_call("ntdll.dll", "NtQueryKey", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_enumerate_key_impl(
    key_handle: u64,
    index: u32,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    if !ret_len.is_null() {
        // SAFETY: `ret_len` writable 4 byte bila non-null.
        unsafe { ret_len.write_unaligned(0) };
    }
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    let Some(key_id) = lookup_key_id(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some(sub_name) = registry_store::nt_reg_enumerate_subkey(key_id, index) else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let wide = utf8_to_utf16le(core::str::from_utf8(&sub_name).unwrap_or(""));
    let name_bytes = u32::try_from(wide.len().saturating_mul(2)).unwrap_or(0);
    let needed = 16u32.saturating_add(name_bytes);
    if !ret_len.is_null() {
        // SAFETY: `ret_len` non-null writable 4 byte.
        unsafe { ret_len.write_unaligned(needed) };
    }
    if info_buf.is_null() || info_len < needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: `info_buf` non-null dan `info_len >= 16 + name_bytes`.
    unsafe {
        core::ptr::write_bytes(info_buf, 0, 16);
        info_buf.add(12).cast::<u32>().write_unaligned(name_bytes);
        let dst = info_buf.add(16).cast::<u16>();
        for (i, &w) in wide.iter().enumerate() {
            dst.add(i).write_unaligned(w);
        }
    }
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_query_value_key_impl(
    key_handle: u64,
    value_name: *const u8,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    if !ret_len.is_null() {
        // SAFETY: `ret_len` writable 4 byte bila non-null.
        unsafe { ret_len.write_unaligned(0) };
    }
    let Some(key_id) = lookup_key_id(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let name = read_unicode_string_utf8(u64::try_from(value_name.addr()).unwrap_or(0))
        .unwrap_or_default();
    let Some((val_type, data)) = registry_store::nt_reg_query_value(key_id, name.as_bytes()) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let status = match info_class {
        // KeyValueBasicInformation (0)
        0 => {
            let wide = utf8_to_utf16le(&name);
            let name_bytes = u32::try_from(wide.len().saturating_mul(2)).unwrap_or(0);
            let needed = 12u32.saturating_add(name_bytes);
            if !ret_len.is_null() {
                // SAFETY: `ret_len` non-null writable 4 byte.
                unsafe { ret_len.write_unaligned(needed) };
            }
            if info_buf.is_null() || info_len < needed {
                STATUS_BUFFER_TOO_SMALL
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 12 + name_bytes`.
                unsafe {
                    info_buf.add(0).cast::<u32>().write_unaligned(0);
                    info_buf.add(4).cast::<u32>().write_unaligned(val_type);
                    info_buf.add(8).cast::<u32>().write_unaligned(name_bytes);
                    let dst = info_buf.add(12).cast::<u16>();
                    for (i, &w) in wide.iter().enumerate() {
                        dst.add(i).write_unaligned(w);
                    }
                }
                STATUS_SUCCESS
            }
        }
        // KeyValueFullInformation (1)
        1 => {
            let wide = utf8_to_utf16le(&name);
            let name_bytes = u32::try_from(wide.len().saturating_mul(2)).unwrap_or(0);
            let data_off = (20u32.saturating_add(name_bytes).saturating_add(3)) & !3;
            let data_len = u32::try_from(data.len()).unwrap_or(0);
            let needed = data_off.saturating_add(data_len);
            if !ret_len.is_null() {
                // SAFETY: `ret_len` non-null writable 4 byte.
                unsafe { ret_len.write_unaligned(needed) };
            }
            if info_buf.is_null() || info_len < needed {
                STATUS_BUFFER_OVERFLOW
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= data_off + data_len`.
                unsafe {
                    core::ptr::write_bytes(info_buf, 0, usize::try_from(data_off).unwrap_or(20));
                    info_buf.add(4).cast::<u32>().write_unaligned(val_type);
                    info_buf.add(8).cast::<u32>().write_unaligned(data_off);
                    info_buf.add(12).cast::<u32>().write_unaligned(data_len);
                    info_buf.add(16).cast::<u32>().write_unaligned(name_bytes);
                    let dst = info_buf.add(20).cast::<u16>();
                    for (i, &w) in wide.iter().enumerate() {
                        dst.add(i).write_unaligned(w);
                    }
                    core::ptr::copy_nonoverlapping(
                        data.as_ptr(),
                        info_buf.add(usize::try_from(data_off).unwrap_or(20)),
                        data.len(),
                    );
                }
                STATUS_SUCCESS
            }
        }
        // KeyValuePartialInformation (2)
        2 => {
            let data_len = u32::try_from(data.len()).unwrap_or(0);
            let needed = 12u32.saturating_add(data_len);
            if !ret_len.is_null() {
                // SAFETY: `ret_len` non-null writable 4 byte.
                unsafe { ret_len.write_unaligned(needed) };
            }
            if info_buf.is_null() || info_len < 12 {
                STATUS_BUFFER_TOO_SMALL
            } else if info_len < needed {
                let copy_len = usize::try_from(info_len - 12).unwrap_or(0).min(data.len());
                // SAFETY: `info_buf` non-null dan `info_len >= 12 + copy_len`.
                unsafe {
                    info_buf.add(0).cast::<u32>().write_unaligned(0);
                    info_buf.add(4).cast::<u32>().write_unaligned(val_type);
                    info_buf.add(8).cast::<u32>().write_unaligned(data_len);
                    if copy_len > 0 {
                        core::ptr::copy_nonoverlapping(data.as_ptr(), info_buf.add(12), copy_len);
                    }
                }
                STATUS_BUFFER_OVERFLOW
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 12 + data_len`.
                unsafe {
                    info_buf.add(0).cast::<u32>().write_unaligned(0);
                    info_buf.add(4).cast::<u32>().write_unaligned(val_type);
                    info_buf.add(8).cast::<u32>().write_unaligned(data_len);
                    core::ptr::copy_nonoverlapping(data.as_ptr(), info_buf.add(12), data.len());
                }
                STATUS_SUCCESS
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    };
    trace_named_call("ntdll.dll", "NtQueryValueKey", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_set_value_key_impl(
    key_handle: u64,
    value_name: *const u8,
    _title_index: u32,
    val_type: u32,
    data: *const u8,
    data_len: u32,
) -> u32 {
    let Some(key_id) = lookup_key_id(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let name = read_unicode_string_utf8(u64::try_from(value_name.addr()).unwrap_or(0))
        .unwrap_or_default();
    let len = usize::try_from(data_len).unwrap_or(0);
    let slice = if data.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: `data` readable sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    registry_store::nt_reg_set_value(key_id, name.as_bytes(), val_type, slice);
    trace_named_call("ntdll.dll", "NtSetValueKey", u64::from(STATUS_SUCCESS));
    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_oa(name_utf16: &[u16], ustr: &mut UnicodeStringLayout, oa: &mut ObjectAttributes64) {
        let len_u16 = u16::try_from(name_utf16.len() * 2).unwrap_or(0);
        *ustr = UnicodeStringLayout {
            length: len_u16,
            maximum_length: len_u16.saturating_add(2),
            padding0: 0,
            buffer: u64::try_from(name_utf16.as_ptr().addr()).unwrap_or(0),
        };
        *oa = ObjectAttributes64 {
            length: 48,
            pad0: 0,
            root_directory: 0,
            object_name: u64::try_from(core::ptr::from_ref(ustr).addr()).unwrap_or(0),
            attributes: 0x40,
            pad1: 0,
            security_descriptor: 0,
            security_qos: 0,
        };
    }

    #[test]
    fn ntdll_registry_create_set_query_partial_and_nt_close_roundtrip() {
        let _serial = crate::runtime::state::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let Ok(ntsync) = crate::platform::ntsync_device::LinuxNtSyncDevice::open() else {
            return;
        };
        let trap = match crate::platform::trap_thunk::TrapTable::build(
            smallvec::SmallVec::new(),
            portable_executable::VirtualAddress::new(0x1000),
        ) {
            Ok(t) => t,
            Err(err) => panic!("trap table failed: {err:?}"),
        };
        let fs = crate::platform::filesystem::HostFilesystem::new(b"/tmp");
        let loader = crate::runtime::module_loader::ModuleLoader::new(
            fs,
            portable_executable::VirtualAddress::new(0x1000),
        );
        let state = crate::runtime::sync_primitives::FutexLock::new(
            crate::runtime::state::RuntimeState::new(
                ntsync,
                trap,
                loader,
                crate::runtime::image_loader::SymbolTraceMode::Disabled,
                0,
            ),
        );
        let _guard = crate::runtime::state::ActiveRuntimeGuard::install(&state);

        let key_w = utf8_to_utf16le(r"\Registry\Machine\Software\TestKey");
        let mut ustr = UnicodeStringLayout::default();
        let mut oa = ObjectAttributes64 {
            length: 48,
            pad0: 0,
            root_directory: 0,
            object_name: 0,
            attributes: 0,
            pad1: 0,
            security_descriptor: 0,
            security_qos: 0,
        };
        make_oa(&key_w, &mut ustr, &mut oa);

        let mut hkey = 0u64;
        let mut disp = 0u32;
        assert_eq!(
            ntdll_nt_create_key_impl(
                &mut hkey,
                0,
                core::ptr::from_ref(&oa).cast::<u8>(),
                0,
                core::ptr::null(),
                0,
                &mut disp
            ),
            STATUS_SUCCESS
        );
        assert_ne!(hkey, 0);

        let val_w = utf8_to_utf16le("Answer");
        let val_ustr = UnicodeStringLayout {
            length: u16::try_from(val_w.len() * 2).unwrap_or(0),
            maximum_length: u16::try_from(val_w.len() * 2 + 2).unwrap_or(0),
            padding0: 0,
            buffer: u64::try_from(val_w.as_ptr().addr()).unwrap_or(0),
        };
        let dword: u32 = 42;
        assert_eq!(
            ntdll_nt_set_value_key_impl(
                hkey,
                core::ptr::from_ref(&val_ustr).cast::<u8>(),
                0,
                4, // REG_DWORD
                core::ptr::from_ref(&dword).cast::<u8>(),
                4
            ),
            STATUS_SUCCESS
        );

        let mut out = [0u8; 64];
        let mut ret = 0u32;
        assert_eq!(
            ntdll_nt_query_value_key_impl(
                hkey,
                core::ptr::from_ref(&val_ustr).cast::<u8>(),
                2, // KeyValuePartialInformation
                out.as_mut_ptr(),
                64,
                &mut ret
            ),
            STATUS_SUCCESS
        );
        assert_eq!(u32::from_le_bytes([out[4], out[5], out[6], out[7]]), 4);
        assert_eq!(u32::from_le_bytes([out[8], out[9], out[10], out[11]]), 4);
        assert_eq!(u32::from_le_bytes([out[12], out[13], out[14], out[15]]), 42);

        // Verify NtQueryObject(1) & (2) for Key handle.
        let mut obj_buf = [0u8; 256];
        assert_eq!(
            crate::win32::ntdll::ntdll_nt_query_object(hkey, 1, obj_buf.as_mut_ptr(), 256, &mut ret),
            STATUS_SUCCESS
        );
        // SAFETY: `obj_buf` berisi `UnicodeStringLayout` hasil `NtQueryObject(1)`.
        let obj_hdr = unsafe { obj_buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
        // SAFETY: Buffer nama objek berada di dalam `obj_buf`.
        let obj_name = unsafe {
            let s = core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u16>(usize::try_from(obj_hdr.buffer).unwrap_or(0)),
                usize::from(obj_hdr.length) / 2,
            );
            utf16le_to_utf8(s)
        };
        assert!(
            core::str::from_utf8(&obj_name)
                .unwrap_or("")
                .eq_ignore_ascii_case(r"\Registry\Machine\Software\TestKey")
        );

        assert_eq!(
            crate::win32::ntdll::ntdll_nt_query_object(hkey, 2, obj_buf.as_mut_ptr(), 256, &mut ret),
            STATUS_SUCCESS
        );
        // SAFETY: `obj_buf` berisi `UnicodeStringLayout` hasil `NtQueryObject(2)`.
        let ty_hdr = unsafe { obj_buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
        // SAFETY: Buffer nama tipe berada di dalam `obj_buf`.
        let ty_name = unsafe {
            let s = core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u16>(usize::try_from(ty_hdr.buffer).unwrap_or(0)),
                usize::from(ty_hdr.length) / 2,
            );
            utf16le_to_utf8(s)
        };
        assert_eq!(core::str::from_utf8(&ty_name).unwrap_or(""), "Key");

        // Close via NtClose -> handle becomes invalid.
        assert_eq!(crate::win32::ntdll::ntdll_nt_close(hkey), STATUS_SUCCESS);
        assert_eq!(
            ntdll_nt_query_value_key_impl(
                hkey,
                core::ptr::from_ref(&val_ustr).cast::<u8>(),
                2,
                out.as_mut_ptr(),
                64,
                &mut ret
            ),
            STATUS_INVALID_HANDLE
        );
    }
}
