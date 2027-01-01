// Copyright (c) budicuy by dolphin developer 2026
//! API Win32 Registry, keamanan/ACL, dan resolver ekstensi `advapi32.dll`.

use super::registry_store::*;

pub(super) extern "win64" fn advapi32_reg_delete_value_a(hkey: u64, val_name: *const u8) -> u32 {
    let name = read_ansi_bytes(val_name).unwrap_or_default();
    let mut store = REG_STORE.lock();
    let Some(node) = store.iter_mut().find(|n| n.handle == hkey) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let prev = node.values.len();
    node.values.retain(|v| !v.name.eq_ignore_ascii_case(&name));
    if node.values.len() < prev {
        persist_reg_store_snapshot(&store);
        ERROR_SUCCESS
    } else {
        ERROR_FILE_NOT_FOUND
    }
}

pub(super) extern "win64" fn advapi32_reg_open_key_a(
    hkey: u64,
    sub_key: *const u8,
    out_hkey: *mut u64,
) -> u32 {
    if sub_key.is_null() {
        if !out_hkey.is_null() {
            // SAFETY: Pemanggil Win32 menjamin `out_hkey` writable 8 byte.
            unsafe { out_hkey.write(hkey) };
        }
        return ERROR_SUCCESS;
    }
    advapi32_reg_open_key_ex_a(hkey, sub_key, 0, 0x0002_0019, out_hkey)
}

pub(crate) extern "win64" fn advapi32_reg_open_key_ex_a(
    hkey: u64,
    sub_key: *const u8,
    _opts: u32,
    _sam: u32,
    out_hkey: *mut u64,
) -> u32 {
    let Some(sub) = read_ansi_bytes(sub_key) else {
        return ERROR_FILE_NOT_FOUND;
    };
    match reg_open_key_inner(hkey, &sub) {
        Some(h) => {
            if !out_hkey.is_null() {
                // SAFETY: writable 8 byte.
                unsafe { out_hkey.write(h) };
            }
            ERROR_SUCCESS
        }
        None => {
            if !out_hkey.is_null() {
                // SAFETY: writable 8 byte.
                unsafe { out_hkey.write(0) };
            }
            ERROR_FILE_NOT_FOUND
        }
    }
}

pub(crate) extern "win64" fn advapi32_reg_query_value_ex_w(
    hkey: u64,
    val_name: *const u16,
    _res: u64,
    type_out: *mut u32,
    data_out: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    advapi32_reg_get_value_w(
        hkey,
        core::ptr::null(),
        val_name,
        0,
        type_out,
        data_out,
        cb_data,
    )
}

pub(crate) extern "win64" fn advapi32_reg_query_value_ex_a(
    hkey: u64,
    val_name: *const u8,
    _res: u64,
    type_out: *mut u32,
    data_out: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    let name = read_ansi_bytes(val_name).unwrap_or_default();
    let store = REG_STORE.lock();
    let Some(node) = store.iter().find(|n| n.handle == hkey) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let Some(val) = node.values.iter().find(|v| v.name.eq_ignore_ascii_case(&name)) else {
        return ERROR_FILE_NOT_FOUND;
    };
    if !type_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { type_out.write(val.value_type) };
    }
    let needed = u32::try_from(val.data.len()).unwrap_or(0);
    if !cb_data.is_null() {
        // SAFETY: readable/writable 4 byte.
        let cap = unsafe { cb_data.read() };
        // SAFETY: writable 4 byte.
        unsafe { cb_data.write(needed) };
        if !data_out.is_null() {
            if cap >= needed {
                if !val.data.is_empty() {
                    // SAFETY: `val.data.len() <= cap`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(val.data.as_ptr(), data_out, val.data.len());
                    }
                }
            } else {
                return ERROR_MORE_DATA;
            }
        }
    }
    ERROR_SUCCESS
}

pub(crate) extern "win64" fn advapi32_reg_close_key_store(_hkey: u64) -> u32 {
    ERROR_SUCCESS
}

fn collect_direct_subkeys<'a>(store: &'a [RegKeyNode], parent_path: &[u8]) -> Vec<&'a [u8]> {
    let mut out: Vec<&'a [u8]> = Vec::new();
    for node in store {
        let Some(rest) = node.path_lower.strip_prefix(parent_path) else {
            continue;
        };
        let Some(child_rest) = rest.strip_prefix(b"\\") else {
            continue;
        };
        let child = match child_rest.iter().position(|&b| b == b'\\') {
            Some(pos) => &child_rest[..pos],
            None => child_rest,
        };
        if !child.is_empty() && !out.iter().any(|existing| existing.eq_ignore_ascii_case(child)) {
            out.push(child);
        }
    }
    out
}

pub(super) extern "win64" fn advapi32_reg_enum_value_w(
    hkey: u64,
    index: u32,
    name_out: *mut u16,
    cch_name: *mut u32,
    _reserved: u64,
    type_out: *mut u32,
    data_out: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    if cch_name.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    let store = REG_STORE.lock();
    let Some(node) = store.iter().find(|n| n.handle == hkey) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let Some(val) = node.values.get(usize::try_from(index).unwrap_or(usize::MAX)) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let name_str = core::str::from_utf8(&val.name).unwrap_or("");
    let wide = utf8_to_utf16le(name_str);
    let name_units = u32::try_from(wide.len()).unwrap_or(0);
    // SAFETY: `cch_name` telah diverifikasi non-null readable/writable 4 byte.
    let cap_units = unsafe { cch_name.read() };
    if name_out.is_null() || cap_units <= name_units {
        // SAFETY: Menulis kapasitas dibutuhkan tanpa NUL (atau dengan NUL pada buffer kecil).
        unsafe { cch_name.write(name_units.saturating_add(1)) };
        return ERROR_MORE_DATA;
    }
    // SAFETY: `name_out` writable sepanjang `cap_units > wide.len()`.
    unsafe {
        if !wide.is_empty() {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), name_out, wide.len());
        }
        name_out.add(wide.len()).write(0);
        cch_name.write(name_units);
    }
    if !type_out.is_null() {
        // SAFETY: `type_out` non-null writable 4 byte.
        unsafe { type_out.write(val.value_type) };
    }
    if !cb_data.is_null() {
        let needed = u32::try_from(val.data.len()).unwrap_or(0);
        // SAFETY: `cb_data` non-null readable/writable 4 byte.
        let cap_bytes = unsafe { cb_data.read() };
        // SAFETY: Menulis panjang data aktual dalam byte.
        unsafe { cb_data.write(needed) };
        if !data_out.is_null() {
            if cap_bytes < needed {
                return ERROR_MORE_DATA;
            }
            if !val.data.is_empty() {
                // SAFETY: `val.data.len() <= cap_bytes`.
                unsafe {
                    core::ptr::copy_nonoverlapping(val.data.as_ptr(), data_out, val.data.len());
                }
            }
        }
    }
    ERROR_SUCCESS
}

pub(crate) extern "win64" fn advapi32_reg_enum_key_ex_w(
    hkey: u64,
    index: u32,
    name_out: *mut u16,
    cch_name: *mut u32,
    _reserved: u64,
    _class: *mut u16,
    _cch_class: *mut u32,
    _last_write: *mut u64,
) -> u32 {
    if cch_name.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    let store = REG_STORE.lock();
    let parent_path = if let Some(node) = store.iter().find(|n| n.handle == hkey) {
        node.path_lower.as_slice()
    } else {
        return ERROR_NO_MORE_ITEMS;
    };
    let children = collect_direct_subkeys(&store, parent_path);
    let Some(child) = children.get(usize::try_from(index).unwrap_or(usize::MAX)) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let child_str = core::str::from_utf8(child).unwrap_or("");
    let wide = utf8_to_utf16le(child_str);
    let needed = u32::try_from(wide.len()).unwrap_or(0);
    // SAFETY: `cch_name` non-null readable/writable 4 byte.
    let cap = unsafe { cch_name.read() };
    if name_out.is_null() || cap <= needed {
        // SAFETY: Menulis ukuran buffer dibutuhkan.
        unsafe { cch_name.write(needed.saturating_add(1)) };
        return ERROR_MORE_DATA;
    }
    // SAFETY: `name_out` writable sepanjang `cap > wide.len()`.
    unsafe {
        if !wide.is_empty() {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), name_out, wide.len());
        }
        name_out.add(wide.len()).write(0);
        cch_name.write(needed);
    }
    ERROR_SUCCESS
}

pub(super) extern "win64" fn advapi32_reg_enum_key_ex_a(
    hkey: u64,
    index: u32,
    name_out: *mut u8,
    cch_name: *mut u32,
    _reserved: u64,
    _class: *mut u8,
    _cch_class: *mut u32,
    _last_write: *mut u64,
) -> u32 {
    if cch_name.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    let store = REG_STORE.lock();
    let Some(node) = store.iter().find(|n| n.handle == hkey) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let children = collect_direct_subkeys(&store, &node.path_lower);
    let Some(child) = children.get(usize::try_from(index).unwrap_or(usize::MAX)) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let needed = u32::try_from(child.len()).unwrap_or(0);
    // SAFETY: `cch_name` non-null readable/writable 4 byte.
    let cap = unsafe { cch_name.read() };
    if name_out.is_null() || cap <= needed {
        // SAFETY: Menulis ukuran buffer dibutuhkan.
        unsafe { cch_name.write(needed.saturating_add(1)) };
        return ERROR_MORE_DATA;
    }
    // SAFETY: `name_out` writable sepanjang `cap > child.len()`.
    unsafe {
        if !child.is_empty() {
            core::ptr::copy_nonoverlapping(child.as_ptr(), name_out, child.len());
        }
        name_out.add(child.len()).write(0);
        cch_name.write(needed);
    }
    ERROR_SUCCESS
}

pub(super) extern "win64" fn advapi32_reg_enum_key_a(
    hkey: u64,
    index: u32,
    name_out: *mut u8,
    cch_name: u32,
) -> u32 {
    let mut cap = cch_name;
    advapi32_reg_enum_key_ex_a(
        hkey,
        index,
        name_out,
        &mut cap,
        0,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    )
}

pub(super) extern "win64" fn advapi32_reg_query_info_key_w(
    hkey: u64,
    _class: u64,
    _class_len: u64,
    _res: u64,
    subkeys: *mut u32,
    max_sub: *mut u32,
    max_cls: *mut u32,
    values: *mut u32,
    max_val_name: *mut u32,
    max_val: *mut u32,
) -> u32 {
    let store = REG_STORE.lock();
    let (sub_cnt, max_sub_len, val_cnt, max_vname_len, max_vdata_len) =
        if let Some(node) = store.iter().find(|n| n.handle == hkey) {
            let children = collect_direct_subkeys(&store, &node.path_lower);
            let sc = u32::try_from(children.len()).unwrap_or(0);
            let msl = children
                .iter()
                .map(|c| {
                    let s = core::str::from_utf8(c).unwrap_or("");
                    u32::try_from(utf8_to_utf16le(s).len()).unwrap_or(0)
                })
                .max()
                .unwrap_or(0);
            let vc = u32::try_from(node.values.len()).unwrap_or(0);
            let mvn = node
                .values
                .iter()
                .map(|v| {
                    let s = core::str::from_utf8(&v.name).unwrap_or("");
                    u32::try_from(utf8_to_utf16le(s).len()).unwrap_or(0)
                })
                .max()
                .unwrap_or(0);
            let mvd = node
                .values
                .iter()
                .map(|v| u32::try_from(v.data.len()).unwrap_or(0))
                .max()
                .unwrap_or(0);
            (sc, msl, vc, mvn, mvd)
        } else {
            (0, 0, 0, 0, 0)
        };
    for (ptr, val) in [
        (subkeys, sub_cnt),
        (max_sub, max_sub_len),
        (max_cls, 0),
        (values, val_cnt),
        (max_val_name, max_vname_len),
        (max_val, max_vdata_len),
    ] {
        if !ptr.is_null() {
            // SAFETY: Setiap pointer output non-null writable 4 byte sesuai kontrak `RegQueryInfoKey*`.
            unsafe { ptr.write(val) };
        }
    }
    ERROR_SUCCESS
}

pub(super) extern "win64" fn advapi32_get_user_name_w(buf: *mut u16, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let n = write_wide_out(buf, cap, "player");
    // SAFETY: `size_ptr` writable 4 byte.
    unsafe { size_ptr.write(n.saturating_add(1)) };
    1
}

pub(super) extern "win64" fn advapi32_get_user_name_a(buf: *mut u8, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let n = write_ansi_out(buf, cap, "player");
    // SAFETY: `size_ptr` writable 4 byte.
    unsafe { size_ptr.write(n.saturating_add(1)) };
    1
}

pub(super) extern "win64" fn advapi32_crypt_gen_random(_prov: u64, len: u32, buf: *mut u8) -> i32 {
    if buf.is_null() || len == 0 {
        return 0;
    }
    let n = usize::try_from(len).unwrap_or(0);
    // SAFETY: `buf` writable sepanjang `n`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    i32::from(sys_getrandom(slice, 0).is_ok())
}

/// fill_random_with - Mengisi seluruh `buf` sambil mengulang short read dan `EINTR`.
pub(super) fn fill_random_with<F>(buf: &mut [u8], mut fill: F) -> bool
where
    F: FnMut(&mut [u8]) -> Result<usize, crate::platform::syscall::Errno>,
{
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(tail) = buf.get_mut(filled..) else {
            return false;
        };
        match fill(tail) {
            Ok(0) => return false,
            Ok(written) => {
                if written > tail.len() {
                    return false;
                }
                let Some(next) = filled.checked_add(written) else {
                    return false;
                };
                filled = next;
            }
            Err(err) if err == crate::platform::syscall::Errno::EINTR => continue,
            Err(_) => return false,
        }
    }
    true
}

/// advapi32_system_function_036 - Implementasi `RtlGenRandom` (ABI 2 argumen Win64).
pub(super) extern "win64" fn advapi32_system_function_036(buf: *mut u8, len: u32) -> u8 {
    if len == 0 {
        return 1;
    }
    if buf.is_null() {
        return 0;
    }
    let n = usize::try_from(len).unwrap_or(0);
    // SAFETY: `buf` non-null dan writable sepanjang `n` byte sesuai kontrak `RtlGenRandom`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    u8::from(fill_random_with(slice, |dst| sys_getrandom(dst, 0)))
}

// Stubs dingin advapi32 (SCM, CryptoAPI legacy, Token/SID, EventLog)
define_traced_stub!(adv_stub_adj_tok, "advapi32.dll", "AdjustTokenPrivileges", StubReturnKind::One);

pub(super) extern "win64" fn advapi32_convert_sid_to_string_sid_w(
    sid: *const u8,
    string_sid_out: *mut *mut u16,
) -> i32 {
    if sid.is_null() || string_sid_out.is_null() {
        crate::win32::kernel32::set_current_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    // SAFETY: Struktur `SID` biner minimal 8 byte (revision, sub_auth_count, 6-byte BE authority).
    let (revision, raw_sub_count, auth) = unsafe {
        let rev = sid.read();
        let cnt = usize::from(sid.add(1).read());
        let mut auth_val = 0u64;
        for idx in 0..6usize {
            auth_val = (auth_val << 8) | u64::from(sid.add(2 + idx).read());
        }
        (rev, cnt, auth_val)
    };
    if raw_sub_count > 15 {
        crate::win32::kernel32::set_current_last_error(1337); // ERROR_INVALID_SID
        return 0;
    }
    let sub_count = raw_sub_count;
    let mut text = SmallVec::<[u8; 96]>::new();
    let _ = core::fmt::Write::write_fmt(
        &mut crate::win32::kernel32::StackFmtBuf(&mut text),
        format_args!("S-{revision}-{auth}"),
    );
    for idx in 0..sub_count {
        // SAFETY: Pemanggil menjamin `sid` memuat `sub_count` sub-authority `u32` mulai offset 8.
        let sub = unsafe { sid.add(8 + idx * 4).cast::<u32>().read_unaligned() };
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut text),
            format_args!("-{sub}"),
        );
    }
    let text_str = core::str::from_utf8(&text).unwrap_or("S-1-5-18");
    let mut wide = windows_runtime::core::unicode::utf8_to_utf16le(text_str);
    wide.push(0);
    let bytes_needed = u64::try_from(wide.len().saturating_mul(2)).unwrap_or(2);
    let alloc_ptr = crate::win32::kernel32::win64_heap_alloc(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        0x0000_0008,
        bytes_needed,
    );
    if alloc_ptr.is_null() {
        return 0;
    }
    let dst = alloc_ptr.cast::<u16>();
    // SAFETY: `dst` baru dialokasikan sepanjang `wide.len() * 2` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
        string_sid_out.write_unaligned(dst);
    }
    1
}
define_traced_stub!(adv_stub_crypt_dec, "advapi32.dll", "CryptDecrypt", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_der, "advapi32.dll", "CryptDeriveKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_dk, "advapi32.dll", "CryptDestroyKey", StubReturnKind::One);
define_traced_stub!(adv_stub_crypt_enc, "advapi32.dll", "CryptEncrypt", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_skp, "advapi32.dll", "CryptSetKeyParam", StubReturnKind::Win32Error(120));
pub(super) extern "win64" fn advapi32_reg_open_key_w(
    hkey: u64,
    sub_key: *const u16,
    phk_result: *mut u64,
) -> u32 {
    advapi32_reg_open_key_ex_w(hkey, sub_key, 0, 0, phk_result)
}

pub(super) extern "win64" fn advapi32_reg_delete_value_w(hkey: u64, value_name: *const u16) -> u32 {
    let Some(name_bytes) = read_wide_bytes(value_name) else {
        return 2; // ERROR_FILE_NOT_FOUND
    };
    let mut nul = SmallVec::<[u8; 128]>::new();
    nul.extend_from_slice(&name_bytes);
    nul.push(0);
    advapi32_reg_delete_value_a(hkey, nul.as_ptr())
}

pub(super) extern "win64" fn advapi32_event_register(
    _provider_id: u64,
    _enable_callback: u64,
    _callback_context: u64,
    reg_handle_out: *mut u64,
) -> u32 {
    if !reg_handle_out.is_null() {
        // SAFETY: `reg_handle_out` valid dan writable 8 byte sesuai kontrak ETW `EventRegister`.
        unsafe { *reg_handle_out = 1 };
    }
    0 // ERROR_SUCCESS
}

pub(super) extern "win64" fn advapi32_event_unregister(_reg_handle: u64) -> u32 {
    0 // ERROR_SUCCESS
}

pub(super) extern "win64" fn advapi32_event_write(
    _reg_handle: u64,
    _event_descriptor: u64,
    _user_data_count: u32,
    _user_data: u64,
) -> u32 {
    0 // ERROR_SUCCESS
}

pub(super) extern "win64" fn advapi32_event_set_information(
    _reg_handle: u64,
    _info_class: u32,
    _event_info: u64,
    _info_len: u32,
) -> u32 {
    0 // ERROR_SUCCESS
}

define_traced_stub!(adv_stub_crypt_enum_prov, "advapi32.dll", "CryptEnumProvidersW", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_exp_key, "advapi32.dll", "CryptExportKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_get_pp, "advapi32.dll", "CryptGetProvParam", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_get_uk, "advapi32.dll", "CryptGetUserKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_imp_key, "advapi32.dll", "CryptImportKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_set_hp, "advapi32.dll", "CryptSetHashParam", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_sign_hw, "advapi32.dll", "CryptSignHashW", StubReturnKind::Win32Error(120));

define_traced_stub!(adv_stub_dereg_ev, "advapi32.dll", "DeregisterEventSource", StubReturnKind::One);
#[repr(C)]
struct HwProfileInfoALayout {
    dw_dock_info: u32,
    sz_hw_profile_guid: [u8; 39],
    sz_hw_profile_name: [u8; 80],
}

extern "win64" fn advapi32_get_current_hw_profile_a(info_ptr: *mut HwProfileInfoALayout) -> i32 {
    if info_ptr.is_null() {
        crate::win32::kernel32::set_last_error_code_inner(87);
        crate::trace_named_call("advapi32.dll", "GetCurrentHwProfileA", 0);
        return 0;
    }
    let mut out = HwProfileInfoALayout {
        dw_dock_info: 2, // DOCKINFO_DOCKED
        sz_hw_profile_guid: [0u8; 39],
        sz_hw_profile_name: [0u8; 80],
    };
    let guid = b"{12340001-1234-1234-1234-123456789012}";
    out.sz_hw_profile_guid[..guid.len()].copy_from_slice(guid);
    let name = b"Wine Profile";
    out.sz_hw_profile_name[..name.len()].copy_from_slice(name);
    // SAFETY: Pemanggil Win32 menjamin `info_ptr` writable sebesar `sizeof(HW_PROFILE_INFOA)` (124 byte).
    unsafe { info_ptr.write_unaligned(out) };
    crate::trace_named_call("advapi32.dll", "GetCurrentHwProfileA", 1);
    1
}
define_traced_stub!(adv_stub_sid_sub, "advapi32.dll", "GetSidSubAuthority", StubReturnKind::Zero);
define_traced_stub!(adv_stub_lk_acct_n, "advapi32.dll", "LookupAccountNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_lk_acct_s, "advapi32.dll", "LookupAccountSidW", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_lk_priv, "advapi32.dll", "LookupPrivilegeValueW", StubReturnKind::One);
define_traced_stub!(adv_stub_open_ttok, "advapi32.dll", "OpenThreadToken", StubReturnKind::Win32Error(1008));
define_traced_stub!(adv_stub_reg_ev, "advapi32.dll", "RegisterEventSourceW", StubReturnKind::Zero);
define_traced_stub!(adv_stub_rep_ev, "advapi32.dll", "ReportEventW", StubReturnKind::One);

/// resolve_advapi32_ext_symbol - Meresolusi simbol tambahan `advapi32.dll` (registry, SCM, token, HW profile).
pub fn resolve_advapi32_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "RegCreateKeyExW" => (advapi32_reg_create_key_ex_w as *const ()).addr(),
        "RegCreateKeyW" => (advapi32_reg_create_key_w as *const ()).addr(),
        "RegOpenKeyA" => (advapi32_reg_open_key_a as *const ()).addr(),
        "RegOpenKeyExW" => (advapi32_reg_open_key_ex_w as *const ()).addr(),
        "RegOpenKeyExA" => (advapi32_reg_open_key_ex_a as *const ()).addr(),
        "RegQueryValueExW" => (advapi32_reg_query_value_ex_w as *const ()).addr(),
        "RegQueryValueExA" => (advapi32_reg_query_value_ex_a as *const ()).addr(),
        "RegCloseKey" => (advapi32_reg_close_key_store as *const ()).addr(),
        "RegSetValueExW" => (advapi32_reg_set_value_ex_w as *const ()).addr(),
        "RegSetValueExA" => (advapi32_reg_set_value_ex_a as *const ()).addr(),
        "RegGetValueW" => (advapi32_reg_get_value_w as *const ()).addr(),
        "RegDeleteValueA" => (advapi32_reg_delete_value_a as *const ()).addr(),
        "RegEnumKeyA" => (advapi32_reg_enum_key_a as *const ()).addr(),
        "RegEnumKeyExW" => (advapi32_reg_enum_key_ex_w as *const ()).addr(),
        "RegEnumValueW" => (advapi32_reg_enum_value_w as *const ()).addr(),
        "RegQueryInfoKeyA" | "RegQueryInfoKeyW" => (advapi32_reg_query_info_key_w as *const ()).addr(),
        "GetUserNameW" => (advapi32_get_user_name_w as *const ()).addr(),
        "GetUserNameA" => (advapi32_get_user_name_a as *const ()).addr(),
        "CryptGenRandom" => (advapi32_crypt_gen_random as *const ()).addr(),
        "SystemFunction036" => (advapi32_system_function_036 as *const ()).addr(),
        "AdjustTokenPrivileges" => (adv_stub_adj_tok as *const ()).addr(),
        "ChangeServiceConfigA" => (crate::win32::advapi32::scm::advapi32_change_service_config_a as *const ()).addr(),
        "ChangeServiceConfigW" => (crate::win32::advapi32::scm::advapi32_change_service_config_w as *const ()).addr(),
        "CloseServiceHandle" => (crate::win32::advapi32::scm::advapi32_close_service_handle as *const ()).addr(),
        "ControlService" => (crate::win32::advapi32::scm::advapi32_control_service as *const ()).addr(),
        "ConvertSidToStringSidW" => (advapi32_convert_sid_to_string_sid_w as *const ()).addr(),
        "CreateServiceA" => (crate::win32::advapi32::scm::advapi32_create_service_a as *const ()).addr(),
        "CreateServiceW" => (crate::win32::advapi32::scm::advapi32_create_service_w as *const ()).addr(),
        "CryptDecrypt" => (adv_stub_crypt_dec as *const ()).addr(),
        "CryptDeriveKey" => (adv_stub_crypt_der as *const ()).addr(),
        "OpenSCManagerA" => (crate::win32::advapi32::scm::advapi32_open_sc_manager_a as *const ()).addr(),
        "OpenServiceA" => (crate::win32::advapi32::scm::advapi32_open_service_a as *const ()).addr(),
        "QueryServiceConfigW" => (crate::win32::advapi32::scm::advapi32_query_service_config_w as *const ()).addr(),
        "StartServiceA" => (crate::win32::advapi32::scm::advapi32_start_service_a as *const ()).addr(),
        "CryptDestroyKey" => (adv_stub_crypt_dk as *const ()).addr(),
        "CryptEncrypt" => (adv_stub_crypt_enc as *const ()).addr(),
        "CryptSetKeyParam" => (adv_stub_crypt_skp as *const ()).addr(),
        "DeleteService" => (crate::win32::advapi32::scm::advapi32_delete_service as *const ()).addr(),
        "DeregisterEventSource" => (adv_stub_dereg_ev as *const ()).addr(),
        "EnumServicesStatusExA" => (crate::win32::advapi32::scm::advapi32_enum_services_status_ex_a as *const ()).addr(),
        "EnumServicesStatusExW" => (crate::win32::advapi32::scm::advapi32_enum_services_status_ex_w as *const ()).addr(),
        "GetCurrentHwProfileA" => (advapi32_get_current_hw_profile_a as *const ()).addr(),
        "GetSidSubAuthority" => (adv_stub_sid_sub as *const ()).addr(),
        "LookupAccountNameW" => (adv_stub_lk_acct_n as *const ()).addr(),
        "LookupAccountSidW" => (adv_stub_lk_acct_s as *const ()).addr(),
        "LookupPrivilegeValueW" => (adv_stub_lk_priv as *const ()).addr(),
        "LookupPrivilegeValueA" => {
            (crate::win32::advapi32::security_sd::advapi32_lookup_privilege_value_a as *const ())
                .addr()
        }
        "ConvertStringSecurityDescriptorToSecurityDescriptorW" => {
            (crate::win32::advapi32::security_sd::advapi32_convert_string_sd_to_sd_w as *const ())
                .addr()
        }
        "MakeAbsoluteSD" => {
            (crate::win32::advapi32::security_sd::advapi32_make_absolute_sd as *const ()).addr()
        }
        "OpenSCManagerW" => (crate::win32::advapi32::scm::advapi32_open_sc_manager_w as *const ()).addr(),
        "OpenServiceW" => (crate::win32::advapi32::scm::advapi32_open_service_w as *const ()).addr(),
        "OpenThreadToken" => (adv_stub_open_ttok as *const ()).addr(),
        "QueryServiceStatus" => (crate::win32::advapi32::scm::advapi32_query_service_status as *const ()).addr(),
        "QueryServiceStatusEx" => (crate::win32::advapi32::scm::advapi32_query_service_status_ex as *const ()).addr(),
        "RegisterEventSourceW" => (adv_stub_reg_ev as *const ()).addr(),
        "ReportEventW" => (adv_stub_rep_ev as *const ()).addr(),
        "StartServiceW" => (crate::win32::advapi32::scm::advapi32_start_service_w as *const ()).addr(),
        "StartServiceCtrlDispatcherW" => (crate::win32::advapi32::scm::advapi32_start_service_ctrl_dispatcher_w as *const ()).addr(),
        "StartServiceCtrlDispatcherA" => (crate::win32::advapi32::scm::advapi32_start_service_ctrl_dispatcher_a as *const ()).addr(),
        "RegisterServiceCtrlHandlerExW" => (crate::win32::advapi32::scm::advapi32_register_service_ctrl_handler_ex_w as *const ()).addr(),
        "RegisterServiceCtrlHandlerExA" => (crate::win32::advapi32::scm::advapi32_register_service_ctrl_handler_ex_a as *const ()).addr(),
        "RegisterServiceCtrlHandlerW" => (crate::win32::advapi32::scm::advapi32_register_service_ctrl_handler_w as *const ()).addr(),
        "RegisterServiceCtrlHandlerA" => (crate::win32::advapi32::scm::advapi32_register_service_ctrl_handler_a as *const ()).addr(),
        "SetServiceStatus" => (crate::win32::advapi32::scm::advapi32_set_service_status as *const ()).addr(),
        "SetServiceObjectSecurity" => (adv_stub_lk_priv as *const ()).addr(),
        "ChangeServiceConfig2W" => (crate::win32::advapi32::scm::advapi32_change_service_config2_w as *const ()).addr(),
        "RegOpenKeyW" => (advapi32_reg_open_key_w as *const ()).addr(),
        "RegDeleteValueW" => (advapi32_reg_delete_value_w as *const ()).addr(),
        "RegEnumKeyExA" => (advapi32_reg_enum_key_ex_a as *const ()).addr(),
        "EventRegister" => (advapi32_event_register as *const ()).addr(),
        "EventSetInformation" => (advapi32_event_set_information as *const ()).addr(),
        "EventUnregister" => (advapi32_event_unregister as *const ()).addr(),
        "EventWrite" => (advapi32_event_write as *const ()).addr(),
        "CryptEnumProvidersW" => (adv_stub_crypt_enum_prov as *const ()).addr(),
        "CryptExportKey" => (adv_stub_crypt_exp_key as *const ()).addr(),
        "CryptGetProvParam" => (adv_stub_crypt_get_pp as *const ()).addr(),
        "CryptGetUserKey" => (adv_stub_crypt_get_uk as *const ()).addr(),
        "CryptImportKey" => (adv_stub_crypt_imp_key as *const ()).addr(),
        "CryptSetHashParam" => (adv_stub_crypt_set_hp as *const ()).addr(),
        "CryptSignHashW" => (adv_stub_crypt_sign_hw as *const ()).addr(),
        _ => {
            if let Some(va) = crate::win32::advapi32::resolve_token_crypto_symbol(name) {
                return Some(va);
            }
            return crate::win32::kernel32::ext_a::resolve_advapi32_compat_symbol(name);
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

