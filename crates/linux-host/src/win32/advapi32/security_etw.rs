// Copyright (c) budicuy by dolphin developer 2026
//! Grup API Registry ANSI/W, SID/ACL/SD, ETW, dan EventLog `advapi32.dll` selaras Wine.

extern crate alloc;

use alloc::vec::Vec;
use portable_executable::VirtualAddress;

use super::registry_api::{
    advapi32_reg_close_key_store, advapi32_reg_enum_key_ex_w, advapi32_reg_open_key_ex_a,
    advapi32_reg_query_value_ex_a, advapi32_reg_query_value_ex_w,
};
use super::registry_store::{advapi32_reg_create_key_ex_w, advapi32_reg_set_value_ex_w};
use crate::win32::kernel32::active_heap_alloc;

pub const ADVAPI32_SECURITY_ETW_EXPORTS: &[&str] = &[
    "AccessCheck",
    "AddAccessAllowedAce",
    "AddAccessAllowedAceEx",
    "AddMandatoryAce",
    "AllocateAndInitializeSid",
    "BuildExplicitAccessWithNameW",
    "BuildSecurityDescriptorW",
    "BuildTrusteeWithSidW",
    "ChangeServiceConfig2W",
    "ChangeServiceConfigA",
    "CheckTokenMembership",
    "CloseEventLog",
    "CloseTrace",
    "ControlTraceW",
    "ConvertSidToStringSidA",
    "ConvertStringSidToSidW",
    "CopySid",
    "CreateProcessAsUserW",
    "CreateRestrictedToken",
    "CreateServiceA",
    "CreateWellKnownSid",
    "CryptGenKey",
    "CryptSetProvParam",
    "DuplicateToken",
    "DuplicateTokenEx",
    "EnableTraceEx2",
    "EnumServicesStatusExA",
    "EqualSid",
    "EventActivityIdControl",
    "EventWriteTransfer",
    "FreeSid",
    "GetAce",
    "GetFileSecurityW",
    "GetKernelObjectSecurity",
    "GetLengthSid",
    "GetNamedSecurityInfoA",
    "GetNamedSecurityInfoW",
    "GetSecurityDescriptorControl",
    "GetSecurityDescriptorDacl",
    "GetSecurityDescriptorGroup",
    "GetSecurityDescriptorOwner",
    "GetSecurityDescriptorSacl",
    "GetSecurityInfo",
    "GetSidSubAuthority",
    "GetSidSubAuthorityCount",
    "GetTraceEnableFlags",
    "GetTraceEnableLevel",
    "GetTraceLoggerHandle",
    "ImpersonateSelf",
    "InitializeAcl",
    "InitializeSecurityDescriptor",
    "InitializeSid",
    "IsTextUnicode",
    "IsValidAcl",
    "IsValidSecurityDescriptor",
    "IsValidSid",
    "LogonUserW",
    "LsaNtStatusToWinError",
    "MapGenericMask",
    "OpenEventLogW",
    "OpenSCManagerA",
    "OpenServiceA",
    "OpenTraceW",
    "PrivilegeCheck",
    "ProcessTrace",
    "QueryServiceConfig2W",
    "QueryServiceConfigA",
    "QueryServiceConfigW",
    "ReadEventLogW",
    "RegCreateKeyA",
    "RegCreateKeyExA",
    "RegCreateKeyTransactedW",
    "RegDeleteKeyExW",
    "RegDeleteKeyW",
    "RegDeleteTreeW",
    "RegDisablePredefinedCache",
    "RegEnumKeyW",
    "RegFlushKey",
    "RegGetValueA",
    "RegQueryValueW",
    "RegSaveKeyA",
    "RegSetValueW",
    "RegisterEventSourceA",
    "RegisterServiceCtrlHandlerA",
    "RegisterServiceCtrlHandlerExA",
    "RegisterServiceCtrlHandlerExW",
    "RegisterServiceCtrlHandlerW",
    "RegisterTraceGuidsW",
    "ReportEventA",
    "SetEntriesInAclA",
    "SetEntriesInAclW",
    "SetFileSecurityW",
    "SetKernelObjectSecurity",
    "SetNamedSecurityInfoA",
    "SetNamedSecurityInfoW",
    "SetSecurityDescriptorDacl",
    "SetSecurityInfo",
    "SetServiceStatus",
    "StartServiceA",
    "StartServiceCtrlDispatcherA",
    "StartServiceCtrlDispatcherW",
    "StartTraceW",
    "TraceEvent",
    "TraceSetInformation",
    "UnregisterTraceGuids",
    "RegEnumValueA",
    "SetTokenInformation",
];

fn ansi_to_wide_nul(ptr: *const u8) -> Vec<u16> {
    if ptr.is_null() {
        return alloc::vec![0u16];
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < 4096 {
        // SAFETY: C-string ANSI readable sampai NUL atau batas 4096.
        let b = unsafe { ptr.add(i).read() };
        out.push(u16::from(b));
        if b == 0 {
            return out;
        }
        i += 1;
    }
    out.push(0);
    out
}

extern "win64" fn adv_reg_create_key_ex_a(
    hkey: u64,
    sub_key: *const u8,
    reserved: u32,
    class: *const u8,
    options: u32,
    sam: u32,
    sec: u64,
    result: *mut u64,
    disposition: *mut u32,
) -> u32 {
    let sub_w = ansi_to_wide_nul(sub_key);
    let mut cls_w = if class.is_null() {
        Vec::new()
    } else {
        ansi_to_wide_nul(class)
    };
    let cls_ptr = if cls_w.is_empty() {
        core::ptr::null_mut()
    } else {
        cls_w.as_mut_ptr()
    };
    advapi32_reg_create_key_ex_w(
        hkey,
        sub_w.as_ptr(),
        reserved,
        cls_ptr,
        options,
        sam,
        sec,
        result,
        disposition,
    )
}

extern "win64" fn adv_reg_create_key_a(hkey: u64, sub_key: *const u8, result: *mut u64) -> u32 {
    adv_reg_create_key_ex_a(
        hkey,
        sub_key,
        0,
        core::ptr::null(),
        0,
        0xF003F,
        0,
        result,
        core::ptr::null_mut(),
    )
}

extern "win64" fn adv_reg_create_key_transacted_w(
    hkey: u64,
    sub_key: *const u16,
    reserved: u32,
    class: *mut u16,
    options: u32,
    sam: u32,
    sec: u64,
    result: *mut u64,
    disposition: *mut u32,
) -> u32 {
    advapi32_reg_create_key_ex_w(
        hkey,
        sub_key,
        reserved,
        class,
        options,
        sam,
        sec,
        result,
        disposition,
    )
}

extern "win64" fn adv_reg_enum_key_w(
    hkey: u64,
    index: u32,
    name: *mut u16,
    cch_name: u32,
) -> u32 {
    let mut len = cch_name;
    advapi32_reg_enum_key_ex_w(
        hkey,
        index,
        name,
        &mut len,
        0,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    )
}

extern "win64" fn adv_reg_get_value_a(
    hkey: u64,
    sub_key: *const u8,
    value: *const u8,
    _flags: u32,
    reg_type: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    let mut target = hkey;
    let mut must_close = false;
    if !sub_key.is_null() {
        // SAFETY: `sub_key` non-null.
        if unsafe { sub_key.read() } != 0 {
            let rc = advapi32_reg_open_key_ex_a(hkey, sub_key, 0, 0x20019, &mut target);
            if rc != 0 {
                return rc;
            }
            must_close = true;
        }
    }
    let rc = advapi32_reg_query_value_ex_a(
        target,
        value,
        0,
        reg_type,
        data,
        cb_data,
    );
    if must_close {
        let _ = advapi32_reg_close_key_store(target);
    }
    rc
}

extern "win64" fn adv_reg_query_value_w(
    hkey: u64,
    sub_key: *const u16,
    data: *mut u16,
    cb_data: *mut i32,
) -> u32 {
    let mut cb = if cb_data.is_null() {
        0u32
    } else {
        // SAFETY: `cb_data` non-null.
        u32::try_from(unsafe { cb_data.read_unaligned() }.max(0)).unwrap_or(0)
    };
    let rc = advapi32_reg_query_value_ex_w(
        hkey,
        sub_key,
        0,
        core::ptr::null_mut(),
        data.cast::<u8>(),
        &mut cb,
    );
    if !cb_data.is_null() {
        // SAFETY: `cb_data` non-null.
        unsafe { cb_data.write_unaligned(i32::try_from(cb).unwrap_or(i32::MAX)) };
    }
    rc
}

extern "win64" fn adv_reg_set_value_w(
    hkey: u64,
    sub_key: *const u16,
    reg_type: u32,
    data: *const u16,
    cb_data: u32,
) -> u32 {
    advapi32_reg_set_value_ex_w(hkey, sub_key, 0, reg_type, data.cast::<u8>(), cb_data)
}

extern "win64" fn adv_allocate_and_init_sid(
    authority: *const [u8; 6],
    sub_count: u8,
    sa0: u32,
    sa1: u32,
    out_sid: *mut *mut u8,
) -> i32 {
    if authority.is_null() || out_sid.is_null() {
        return 0;
    }
    let count = usize::from(sub_count.min(8));
    let size = 8 + count * 4;
    let mem = active_heap_alloc(size, true);
    if mem.is_null() {
        return 0;
    }
    // SAFETY: `mem` dialokasikan sebesar `size >= 8`.
    unsafe {
        mem.write(1); // Revision = 1
        mem.add(1).write(sub_count.min(8));
        core::ptr::copy_nonoverlapping(authority.cast::<u8>(), mem.add(2), 6);
        if count >= 1 {
            mem.add(8).cast::<u32>().write_unaligned(sa0);
        }
        if count >= 2 {
            mem.add(12).cast::<u32>().write_unaligned(sa1);
        }
        out_sid.write_unaligned(mem);
    }
    1
}

extern "win64" fn adv_free_sid(sid: *mut u8) -> *mut u8 {
    if !sid.is_null() {
        // SAFETY: `sid` dialokasikan oleh `adv_allocate_and_init_sid`.
        let _ = unsafe { crate::win32::kernel32::active_heap_free(sid) };
    }
    core::ptr::null_mut()
}

use crate::win32::kernel32::set_current_last_error;

fn write_heap_sid(auth: u64, subs: &[u32]) -> *mut u8 {
    let count = subs.len().min(15);
    let size = 8 + count * 4;
    let mem = active_heap_alloc(size, true);
    if mem.is_null() {
        return core::ptr::null_mut();
    }
    let auth_bytes = auth.to_be_bytes();
    // SAFETY: `mem` dialokasikan sebesar `size = 8 + count * 4`.
    unsafe {
        mem.write(1); // Revision = 1
        mem.add(1).write(u8::try_from(count).unwrap_or(0));
        core::ptr::copy_nonoverlapping(auth_bytes[2..8].as_ptr(), mem.add(2), 6);
        for (i, &sa) in subs.iter().take(count).enumerate() {
            mem.add(8 + i * 4).cast::<u32>().write_unaligned(sa);
        }
    }
    mem
}

fn parse_sddl_sid(text: &str) -> Option<(u64, alloc::vec::Vec<u32>)> {
    let known: &[(&str, u64, &[u32])] = &[
        ("WD", 1, &[0]),
        ("CO", 3, &[0]),
        ("CG", 3, &[1]),
        ("OW", 3, &[4]),
        ("NU", 5, &[2]),
        ("IU", 5, &[4]),
        ("SU", 5, &[6]),
        ("AN", 5, &[7]),
        ("PS", 5, &[10]),
        ("AU", 5, &[11]),
        ("RC", 5, &[12]),
        ("SY", 5, &[18]),
        ("BA", 5, &[32, 544]),
        ("BU", 5, &[32, 545]),
        ("BG", 5, &[32, 546]),
        ("AC", 15, &[2, 1]),
        ("LW", 16, &[4096]),
        ("ME", 16, &[8192]),
        ("HI", 16, &[12288]),
    ];
    for &(alias, auth, subs) in known {
        if text.eq_ignore_ascii_case(alias) {
            return Some((auth, subs.to_vec()));
        }
    }
    let rest = text.strip_prefix("S-1-").or_else(|| text.strip_prefix("s-1-"))?;
    let mut parts = rest.split('-');
    let auth_str = parts.next()?;
    let auth = if let Some(hex) = auth_str.strip_prefix("0x").or_else(|| auth_str.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        auth_str.parse::<u64>().ok()?
    };
    let mut subs = alloc::vec::Vec::new();
    for p in parts {
        if subs.len() >= 15 {
            return None;
        }
        subs.push(p.parse::<u32>().ok()?);
    }
    Some((auth, subs))
}

extern "win64" fn adv_convert_string_sid_to_sid_w(
    str_sid: *const u16,
    out_sid: *mut *mut u8,
) -> i32 {
    if str_sid.is_null() || out_sid.is_null() {
        set_current_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let mut buf = [0u16; 128];
    let mut len = 0usize;
    while len < buf.len() {
        // SAFETY: `str_sid` null-terminated UTF-16LE.
        let ch = unsafe { str_sid.add(len).read_unaligned() };
        if ch == 0 {
            break;
        }
        buf[len] = ch;
        len += 1;
    }
    let text = alloc::string::String::from_utf16_lossy(&buf[..len]);
    let Some((auth, subs)) = parse_sddl_sid(text.trim()) else {
        set_current_last_error(1337); // ERROR_INVALID_SID
        return 0;
    };
    let sid = write_heap_sid(auth, &subs);
    if sid.is_null() {
        set_current_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
        return 0;
    }
    // SAFETY: `out_sid` diverifikasi non-null.
    unsafe { out_sid.write_unaligned(sid) };
    1
}

extern "win64" fn adv_create_well_known_sid(
    well_known_type: u32,
    _domain_sid: *const u8,
    out_sid: *mut u8,
    cb_sid: *mut u32,
) -> i32 {
    if cb_sid.is_null() {
        set_current_last_error(87);
        return 0;
    }
    let (auth, subs): (u64, &[u32]) = match well_known_type {
        1 => (1, &[0]),        // WinWorldSid
        11 => (5, &[11]),      // WinAuthenticatedUserSid
        12 => (5, &[12]),      // WinRestrictedCodeSid
        13 => (5, &[7]),       // WinAnonymousSid
        15 => (5, &[4]),       // WinInteractiveSid
        17 => (5, &[6]),       // WinServiceSid
        22 => (5, &[18]),      // WinLocalSystemSid
        26 => (5, &[32, 544]), // WinBuiltinAdministratorsSid
        27 => (5, &[32, 545]), // WinBuiltinUsersSid
        28 => (5, &[32, 546]), // WinBuiltinGuestsSid
        65 => (16, &[4096]),   // WinLowLabelSid
        66 => (16, &[8192]),   // WinMediumLabelSid
        67 => (16, &[12288]),  // WinHighLabelSid
        85 => (15, &[2, 1]),   // WinBuiltinAnyPackageSid
        _ => {
            set_current_last_error(87);
            return 0;
        }
    };
    let needed = u32::try_from(8 + subs.len() * 4).unwrap_or(12);
    // SAFETY: `cb_sid` diverifikasi non-null.
    let cap = unsafe { cb_sid.read_unaligned() };
    // SAFETY: `cb_sid` diverifikasi non-null.
    unsafe { cb_sid.write_unaligned(needed) };
    if out_sid.is_null() || cap < needed {
        set_current_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    let auth_bytes = auth.to_be_bytes();
    // SAFETY: `out_sid` non-null dan memiliki kapasitas `>= needed`.
    unsafe {
        out_sid.write(1);
        out_sid.add(1).write(u8::try_from(subs.len()).unwrap_or(0));
        core::ptr::copy_nonoverlapping(auth_bytes[2..8].as_ptr(), out_sid.add(2), 6);
        for (i, &sa) in subs.iter().enumerate() {
            out_sid.add(8 + i * 4).cast::<u32>().write_unaligned(sa);
        }
    }
    1
}

extern "win64" fn adv_build_trustee_with_sid_w(trustee: *mut u8, sid: *mut u8) {
    if trustee.is_null() {
        return;
    }
    // `TRUSTEE_W` Win64: size 32 bytes; trustee_form=TRUSTEE_IS_SID(0)@16, ptstrName=sid@24.
    // SAFETY: `trustee` non-null dan berukuran 32 byte.
    unsafe {
        core::ptr::write_bytes(trustee, 0, 32);
        trustee.add(24).cast::<*mut u8>().write_unaligned(sid);
    }
}

extern "win64" fn adv_check_token_membership(
    _token: u64,
    _sid: *const u8,
    is_member: *mut i32,
) -> i32 {
    if !is_member.is_null() {
        // SAFETY: `is_member` non-null.
        unsafe { is_member.write_unaligned(0) };
    }
    1
}

extern "win64" fn adv_get_sd_dacl(
    _sd: *const u8,
    present: *mut i32,
    dacl: *mut *mut u8,
    defaulted: *mut i32,
) -> i32 {
    if !present.is_null() {
        // SAFETY: `present` non-null.
        unsafe { present.write_unaligned(0) };
    }
    if !dacl.is_null() {
        // SAFETY: `dacl` non-null.
        unsafe { dacl.write_unaligned(core::ptr::null_mut()) };
    }
    if !defaulted.is_null() {
        // SAFETY: `defaulted` non-null.
        unsafe { defaulted.write_unaligned(0) };
    }
    1
}

extern "win64" fn adv_lsa_ntstatus_to_winerror(status: u32) -> u32 {
    crate::win32::ntdll::ntdll_rtl_nt_status_to_dos_error(status)
}

extern "win64" fn adv_ret_zero() -> u32 {
    0
}

extern "win64" fn adv_ret_one() -> u32 {
    1
}

extern "win64" fn adv_ret_err_not_found() -> u32 {
    2
}

extern "win64" fn adv_get_security_info(
    _handle: u64,
    _obj_type: u32,
    _sec_info: u32,
    owner: *mut *mut u8,
    group: *mut *mut u8,
    dacl: *mut *mut u8,
    sacl: *mut *mut u8,
    sd: *mut *mut u8,
) -> u32 {
    for out in [owner, group, dacl, sacl, sd] {
        if !out.is_null() {
            // SAFETY: Pemanggil Win64 menjamin pointer output writable bila non-null.
            unsafe { out.write_unaligned(core::ptr::null_mut()) };
        }
    }
    50 // ERROR_NOT_SUPPORTED
}

extern "win64" fn adv_set_entries_in_acl(
    _count: u32,
    _entries: *const u8,
    _old_acl: *const u8,
    new_acl: *mut *mut u8,
) -> u32 {
    if !new_acl.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `new_acl` writable bila non-null.
        unsafe { new_acl.write_unaligned(core::ptr::null_mut()) };
    }
    50 // ERROR_NOT_SUPPORTED
}

extern "win64" fn adv_build_security_descriptor_w(
    _owner: *const u8,
    _group: *const u8,
    _access_count: u32,
    _access_entries: *const u8,
    _audit_count: u32,
    _audit_entries: *const u8,
    _old_sd: *const u8,
    size_out: *mut u32,
    sd_out: *mut *mut u8,
) -> u32 {
    if !size_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `size_out` writable bila non-null.
        unsafe { size_out.write_unaligned(0) };
    }
    if !sd_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `sd_out` writable bila non-null.
        unsafe { sd_out.write_unaligned(core::ptr::null_mut()) };
    }
    50 // ERROR_NOT_SUPPORTED
}

extern "win64" fn adv_ret_err_not_supported() -> u32 {
    50
}

extern "win64" fn adv_ret_no_more_items() -> u32 {
    259 // ERROR_NO_MORE_ITEMS
}

pub(crate) fn resolve_advapi32_security_etw_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "RegCreateKeyA" => (adv_reg_create_key_a as *const ()).addr(),
        "RegCreateKeyExA" => (adv_reg_create_key_ex_a as *const ()).addr(),
        "RegCreateKeyTransactedW" => (adv_reg_create_key_transacted_w as *const ()).addr(),
        "RegEnumKeyW" => (adv_reg_enum_key_w as *const ()).addr(),
        "RegGetValueA" => (adv_reg_get_value_a as *const ()).addr(),
        "RegQueryValueW" => (adv_reg_query_value_w as *const ()).addr(),
        "RegSetValueW" => (adv_reg_set_value_w as *const ()).addr(),
        "RegFlushKey" | "RegDisablePredefinedCache" | "RegSaveKeyA" => {
            (adv_ret_zero as *const ()).addr()
        }
        "RegDeleteKeyW" | "RegDeleteKeyExW" | "RegDeleteTreeW" => {
            (adv_ret_err_not_found as *const ()).addr()
        }
        "AllocateAndInitializeSid" => (adv_allocate_and_init_sid as *const ()).addr(),
        "FreeSid" => (adv_free_sid as *const ()).addr(),
        "CheckTokenMembership" => (adv_check_token_membership as *const ()).addr(),
        "GetSecurityDescriptorDacl" => (adv_get_sd_dacl as *const ()).addr(),
        "LsaNtStatusToWinError" => (adv_lsa_ntstatus_to_winerror as *const ()).addr(),
        "CloseEventLog" | "ImpersonateSelf" | "IsValidAcl" | "IsValidSecurityDescriptor"
        | "ReportEventA" => (adv_ret_one as *const ()).addr(),
        "CloseTrace" | "ControlTraceW" | "EnableTraceEx2" | "EventActivityIdControl" | "EventWriteTransfer"
        | "RegisterTraceGuidsW" | "UnregisterTraceGuids" | "TraceEvent"
        | "StartTraceW" | "TraceSetInformation" | "SetSecurityInfo"
        | "SetNamedSecurityInfoA" | "SetNamedSecurityInfoW" | "ProcessTrace" => {
            (adv_ret_zero as *const ()).addr()
        }
        "RegEnumValueA" => (adv_ret_no_more_items as *const ()).addr(),
        "SetTokenInformation" => (adv_ret_zero as *const ()).addr(),
        "GetNamedSecurityInfoA" | "GetNamedSecurityInfoW" | "GetSecurityInfo" => {
            (adv_get_security_info as *const ()).addr()
        }
        "SetEntriesInAclA" | "SetEntriesInAclW" => (adv_set_entries_in_acl as *const ()).addr(),
        "BuildSecurityDescriptorW" => (adv_build_security_descriptor_w as *const ()).addr(),
        "QueryServiceConfigA" | "QueryServiceConfig2W" | "CryptGenKey" | "CryptSetProvParam"
        | "OpenEventLogW" | "ReadEventLogW" | "RegisterEventSourceA" | "OpenTraceW"
        | "GetTraceEnableFlags" | "GetTraceEnableLevel" | "GetTraceLoggerHandle" => {
            (adv_ret_zero as *const ()).addr()
        }
        "BuildTrusteeWithSidW" => (adv_build_trustee_with_sid_w as *const ()).addr(),
        "ConvertStringSidToSidW" => (adv_convert_string_sid_to_sid_w as *const ()).addr(),
        "CreateWellKnownSid" => (adv_create_well_known_sid as *const ()).addr(),
        "AccessCheck" | "AddMandatoryAce" | "BuildExplicitAccessWithNameW"
        | "ConvertSidToStringSidA"
        | "CreateProcessAsUserW" | "CreateRestrictedToken"
        | "DuplicateToken" | "DuplicateTokenEx" | "GetAce" | "GetFileSecurityW"
        | "GetSecurityDescriptorControl" | "GetSecurityDescriptorGroup"
        | "GetSecurityDescriptorOwner" | "InitializeSid" | "IsTextUnicode" | "LogonUserW"
        | "MapGenericMask" | "PrivilegeCheck" | "SetFileSecurityW" => {
            (adv_ret_zero as *const ()).addr()
        }
        _ => return None,
    };
    let _ = adv_ret_err_not_supported;
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
