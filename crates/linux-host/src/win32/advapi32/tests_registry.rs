// Copyright (c) budicuy by dolphin developer 2026
//! Unit test registry `advapi32`, `bcrypt`, `shell32`, `shlwapi`, dan `misc/os_support`.

extern crate alloc;

use super::registry_api::*;
use super::registry_store::*;
use windows_runtime::core::unicode::utf16le_to_utf8;
use crate::win32::crypt32::bcrypt::*;
use crate::win32::misc::os_support::*;
use crate::win32::shell::shell32::*;
use crate::win32::shell::shlwapi::*;

use portable_executable::SymbolLookup;
use windows_runtime::symbols::SymbolRegistry;


#[test]
fn os_builtins_resolve_all_registered_names_and_wldap32_ordinals() {
    let registry = SymbolRegistry::os_core();
    let resolve = |lib: &str, name: &str| match lib {
        "advapi32.dll" => {
            crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(SymbolLookup::Name(name))
        }
        "version.dll" => {
            crate::win32::advapi32::dxvk_base::resolve_version_symbol(SymbolLookup::Name(name))
        }
        "setupapi.dll" => {
            crate::win32::advapi32::dxvk_base::resolve_setupapi_symbol(SymbolLookup::Name(name))
        }
        "shell32.dll" => resolve_shell32_symbol(SymbolLookup::Name(name)),
        "shlwapi.dll" => resolve_shlwapi_symbol(SymbolLookup::Name(name)),
        "bcrypt.dll" => resolve_bcrypt_symbol(SymbolLookup::Name(name)),
        "normaliz.dll" => resolve_normaliz_symbol(SymbolLookup::Name(name)),
        "dbghelp.dll" => resolve_dbghelp_symbol(SymbolLookup::Name(name)),
        "powrprof.dll" => resolve_powrprof_symbol(SymbolLookup::Name(name)),
        "wlanapi.dll" => resolve_wlanapi_symbol(SymbolLookup::Name(name)),
        "iphlpapi.dll" => resolve_iphlpapi_symbol(SymbolLookup::Name(name)),
        _ => None,
    };
    let mut checked = 0usize;
    for entry in registry.entries() {
        if matches!(
            entry.library,
            "advapi32.dll"
                | "version.dll"
                | "setupapi.dll"
                | "shell32.dll"
                | "shlwapi.dll"
                | "bcrypt.dll"
                | "normaliz.dll"
                | "dbghelp.dll"
                | "powrprof.dll"
                | "wlanapi.dll"
                | "iphlpapi.dll"
        ) {
            let Some(found) = resolve(entry.library, entry.name) else {
                panic!("missing {}!{}", entry.library, entry.name);
            };
            assert_ne!(found.as_u64(), 0);
            checked += 1;
        }
    }
    assert!(checked >= 120);
    for ord in registry.ordinal_entries() {
        if ord.library == "wldap32.dll" {
            assert!(
                resolve_wldap32_symbol(SymbolLookup::Ordinal(ord.ordinal)).is_some(),
                "missing wldap32.dll!#{}",
                ord.ordinal
            );
        }
    }
}

#[test]
fn os_builtins_registry_bcrypt_shell32_and_shlwapi_behave_correctly() {
    let mut rand_a = [0u8; 32];
    let mut rand_b = [0u8; 32];
    assert_eq!(bcrypt_gen_random(0, rand_a.as_mut_ptr(), 32, 2), 0);
    assert_eq!(bcrypt_gen_random(0, rand_b.as_mut_ptr(), 32, 2), 0);
    assert_ne!(rand_a, rand_b);

    // In-memory registry roundtrip
    let mut hkey = 0u64;
    let sub_w = utf8_to_utf16le(r"Software\ProbeTest\0");
    assert_eq!(
        advapi32_reg_create_key_w(0x8000_0001, sub_w.as_ptr(), &mut hkey),
        ERROR_SUCCESS
    );
    assert_ne!(hkey, 0);
    let val_name = utf8_to_utf16le("Count\0");
    let dword_val = 77u32.to_le_bytes();
    assert_eq!(
        advapi32_reg_set_value_ex_w(hkey, val_name.as_ptr(), 0, 4, dword_val.as_ptr(), 4),
        ERROR_SUCCESS
    );
    let mut read_buf = [0u8; 4];
    let mut cb = 4u32;
    assert_eq!(
        advapi32_reg_get_value_w(
            hkey,
            core::ptr::null(),
            val_name.as_ptr(),
            0,
            core::ptr::null_mut(),
            read_buf.as_mut_ptr(),
            &mut cb,
        ),
        ERROR_SUCCESS
    );
    assert_eq!(u32::from_le_bytes(read_buf), 77);
    assert_eq!(
        advapi32_reg_delete_value_a(hkey, c"Count".as_ptr().cast::<u8>()),
        ERROR_SUCCESS
    );

    // SHLWAPI path helpers
    let mut combined = [0u16; 64];
    let dir = utf8_to_utf16le("C:\\dir\0");
    let file = utf8_to_utf16le("app.exe\0");
    let _ = shlwapi_path_combine_w(combined.as_mut_ptr(), dir.as_ptr(), file.as_ptr());
    assert_eq!(
        utf16le_to_utf8(&combined[..14]).as_slice(),
        b"C:\\dir\\app.exe".as_slice()
    );
}

#[test]
fn os_builtins_fix_pass_registry_interop_more_data_and_utf16_strstr() {
    // Critical #5: RegCreateKeyExW/RegSetValueExW must be visible to RegOpenKeyExA/RegQueryValueExW/A.
    let mut hkey = 0u64;
    let mut sub_w = utf8_to_utf16le(r"Software\InteropFix");
    sub_w.push(0);
    assert_eq!(
        advapi32_reg_create_key_w(0x8000_0001, sub_w.as_ptr(), &mut hkey),
        ERROR_SUCCESS
    );
    let val_w = utf8_to_utf16le("Num\0");
    let payload = 0x1234_5678u32.to_le_bytes();
    assert_eq!(
        advapi32_reg_set_value_ex_w(hkey, val_w.as_ptr(), 0, 4, payload.as_ptr(), 4),
        ERROR_SUCCESS
    );
    // Important #6: RegGetValueW with small buffer returns ERROR_MORE_DATA (234).
    let mut tiny = [0u8; 2];
    let mut cb_tiny = 2u32;
    assert_eq!(
        advapi32_reg_get_value_w(
            hkey,
            core::ptr::null(),
            val_w.as_ptr(),
            0,
            core::ptr::null_mut(),
            tiny.as_mut_ptr(),
            &mut cb_tiny,
        ),
        234
    );
    assert_eq!(cb_tiny, 4);

    let open_a_addr = match crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(
        SymbolLookup::Name("RegOpenKeyExA"),
    ) {
        Some(va) => va.as_u64(),
        None => panic!("expected RegOpenKeyExA"),
    };
    let open_a_ptr =
        core::ptr::with_exposed_provenance::<()>(usize::try_from(open_a_addr).unwrap_or(0));
    // SAFETY: Signature matches `RegOpenKeyExA`.
    let reg_open_a: extern "win64" fn(u64, *const u8, u32, u32, *mut u64) -> u32 =
        unsafe { core::mem::transmute(open_a_ptr) };
    let mut hkey_a = 0u64;
    assert_eq!(
        reg_open_a(
            0x8000_0001,
            c"Software\\InteropFix".as_ptr().cast::<u8>(),
            0,
            0,
            &mut hkey_a,
        ),
        ERROR_SUCCESS
    );
    assert_ne!(hkey_a, 0);

    // Critical #6: shlwapi_str_str_iw must return UTF-16 unit index 3, not UTF-8 byte index 6.
    let haystack: [u16; 5] = [0x00E9, 0x00E9, 0x00E9, b'x' as u16, 0];
    let needle: [u16; 2] = [b'x' as u16, 0];
    let found = shlwapi_str_str_iw(haystack.as_ptr(), needle.as_ptr());
    // SAFETY: Both pointers refer to `haystack`.
    let offset = unsafe { found.offset_from(haystack.as_ptr()) };
    assert_eq!(offset, 3);
}

#[test]
fn advapi32_system_function_036_fills_random_bytes_and_handles_null_or_zero() {
    let Some(va) = crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(
        SymbolLookup::Name("SystemFunction036"),
    ) else {
        panic!("missing advapi32.dll!SystemFunction036");
    };
    assert_ne!(va.as_u64(), 0);
    let ptr =
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0));
    // SAFETY: ABI Windows `BOOLEAN SystemFunction036(PVOID buf, ULONG len)` (2 parameter).
    let rtl_gen_random: extern "win64" fn(*mut u8, u32) -> u8 =
        unsafe { core::mem::transmute(ptr) };
    assert_eq!(rtl_gen_random(core::ptr::null_mut(), 16), 0);
    assert_eq!(rtl_gen_random(core::ptr::null_mut(), 0), 1);
    let mut buf_a = [0u8; 32];
    let mut buf_b = [0u8; 32];
    assert_eq!(rtl_gen_random(buf_a.as_mut_ptr(), 32), 1);
    assert_eq!(rtl_gen_random(buf_b.as_mut_ptr(), 32), 1);
    assert_ne!(buf_a, buf_b);

    let mut large_a = [0u8; 1024];
    assert_eq!(rtl_gen_random(large_a.as_mut_ptr(), 1024), 1);
    assert!(large_a[512..].iter().any(|&b| b != 0));
}

#[test]
fn fill_random_with_loops_short_reads_retries_eintr_and_rejects_eof_or_error() {
    let mut out = [0u8; 1024];
    let mut step = 0u8;
    let ok = fill_random_with(&mut out, |dst| {
        step = step.saturating_add(1);
        match step {
            1 => {
                dst[..200].fill(0x11);
                Ok(200)
            }
            2 => Err(crate::platform::syscall::Errno::EINTR),
            3 => {
                dst[..300].fill(0x22);
                Ok(300)
            }
            _ => {
                let n = dst.len();
                dst.fill(0x33);
                Ok(n)
            }
        }
    });
    assert!(ok);
    assert_eq!(step, 4);
    assert!(out[..200].iter().all(|&b| b == 0x11));
    assert!(out[200..500].iter().all(|&b| b == 0x22));
    assert!(out[500..].iter().all(|&b| b == 0x33));

    let mut eof_buf = [0u8; 16];
    assert!(!fill_random_with(&mut eof_buf, |_| Ok(0)));
    assert!(!fill_random_with(&mut eof_buf, |_| Err(crate::platform::syscall::Errno::EAGAIN)));
}

#[test]
fn os_builtins_etw_resolves_etw_registry_crypto_stubs_and_12_wldap32_ordinals() {
    for name in [
        "CryptEnumProvidersW",
        "CryptExportKey",
        "CryptGetProvParam",
        "CryptGetUserKey",
        "CryptImportKey",
        "CryptSetHashParam",
        "CryptSignHashW",
        "RegDeleteValueW",
        "RegEnumKeyExA",
        "RegOpenKeyW",
        "EventRegister",
        "EventSetInformation",
        "EventUnregister",
        "EventWrite",
    ] {
        assert!(
            crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(SymbolLookup::Name(name)).is_some(),
            "missing advapi32.dll!{name}"
        );
    }
    let Some(ev_reg_va) =
        crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(SymbolLookup::Name("EventRegister"))
    else {
        panic!("missing EventRegister");
    };
    // SAFETY: Signature `EventRegister(LPCGUID, PENABLECALLBACK, PVOID, PREGHANDLE) -> ULONG`.
    unsafe {
        let ev_reg: extern "win64" fn(u64, u64, u64, *mut u64) -> u32 = core::mem::transmute(
            core::ptr::with_exposed_provenance::<()>(usize::try_from(ev_reg_va.as_u64()).unwrap_or(0)),
        );
        let mut reg_handle = 0u64;
        assert_eq!(ev_reg(0, 0, 0, &mut reg_handle), 0);
        assert_ne!(reg_handle, 0);
    }
    for bname in [
        "BCryptOpenAlgorithmProvider",
        "BCryptCloseAlgorithmProvider",
        "BCryptGetProperty",
        "BCryptSetProperty",
        "BCryptCreateHash",
        "BCryptHashData",
        "BCryptFinishHash",
        "BCryptDestroyHash",
        "BCryptGenerateSymmetricKey",
        "BCryptEncrypt",
        "BCryptDestroyKey",
    ] {
        assert!(
            resolve_bcrypt_symbol(SymbolLookup::Name(bname)).is_some(),
            "missing bcrypt.dll!{bname}"
        );
    }
    for ord in [22u16, 30, 32, 33, 35, 45, 50, 60, 143, 200, 211, 217] {
        assert!(
            resolve_wldap32_symbol(SymbolLookup::Ordinal(ord)).is_some(),
            "missing wldap32.dll!#{ord}"
        );
    }
}

#[test]
fn os_builtins_convert_sid_to_string_and_get_adapters_addresses_succeed() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let lock = crate::runtime::sync_primitives::FutexLock::new(
        crate::win32::kernel32::tests::make_test_state_for_sibling(),
    );
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let Some(sid_va) = crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(SymbolLookup::Name(
        "ConvertSidToStringSidW",
    )) else {
        panic!("missing ConvertSidToStringSidW");
    };
    let Some(addr_va) =
        resolve_iphlpapi_symbol(SymbolLookup::Name("GetAdaptersAddresses"))
    else {
        panic!("missing GetAdaptersAddresses");
    };

    // SAFETY: Memanggil fungsi `extern "win64"` yang baru diresolusi.
    unsafe {
        let convert_sid: extern "win64" fn(*const u8, *mut *mut u16) -> i32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(sid_va.as_u64()).unwrap_or(0),
            ));
        // SID S-1-5-21-100-200-300-1001
        let mut sid_bytes = [0u8; 28];
        sid_bytes[0] = 1; // Revision
        sid_bytes[1] = 5; // SubAuthorityCount
        sid_bytes[7] = 5; // NT Authority
        sid_bytes[8..12].copy_from_slice(&21u32.to_le_bytes());
        sid_bytes[12..16].copy_from_slice(&100u32.to_le_bytes());
        sid_bytes[16..20].copy_from_slice(&200u32.to_le_bytes());
        sid_bytes[20..24].copy_from_slice(&300u32.to_le_bytes());
        sid_bytes[24..28].copy_from_slice(&1001u32.to_le_bytes());
        let mut out_wstr: *mut u16 = core::ptr::null_mut();
        assert_eq!(convert_sid(sid_bytes.as_ptr(), &mut out_wstr), 1);
        assert!(!out_wstr.is_null());
        let mut units = SmallVec::<[u16; 64]>::new();
        let mut idx = 0usize;
        loop {
            let u = out_wstr.add(idx).read();
            if u == 0 {
                break;
            }
            units.push(u);
            idx += 1;
        }
        let utf8 = windows_runtime::core::unicode::utf16le_to_utf8(&units);
        assert_eq!(core::str::from_utf8(&utf8).ok(), Some("S-1-5-21-100-200-300-1001"));
        assert_eq!(convert_sid(core::ptr::null(), &mut out_wstr), 0);

        // SID dengan SubAuthorityCount > 15 wajib ditolak dengan ERROR_INVALID_SID (1337).
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        let mut bad_sid = [0u8; 16];
        bad_sid[0] = 1;
        bad_sid[1] = 16;
        assert_eq!(convert_sid(bad_sid.as_ptr(), &mut out_wstr), 0);
        assert_eq!(crate::win32::kernel32::try_get_current_last_error(), Some(1337));

        // Verifikasi offset ABI `IP_ADAPTER_UNICAST_ADDRESS_LH` Win64 (SOCKET_ADDRESS 16B padded).
        assert_eq!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, prefix_origin), 0x20);
        assert_eq!(
            core::mem::offset_of!(IpAdapterUnicastAddressLayout, on_link_prefix_length),
            0x38
        );

        let get_adapters: extern "win64" fn(u32, u32, u64, *mut u8, *mut u32) -> u32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(addr_va.as_u64()).unwrap_or(0),
            ));
        assert_eq!(get_adapters(0, 0, 0, core::ptr::null_mut(), core::ptr::null_mut()), 87);
        let mut buf_len = 0u32;
        assert_eq!(get_adapters(0, 0, 0, core::ptr::null_mut(), &mut buf_len), 111);
        assert!(buf_len >= 448);
        let mut buf = alloc::vec![0u8; usize::try_from(buf_len).unwrap_or(1024)];
        assert_eq!(get_adapters(0, 0, 0, buf.as_mut_ptr(), &mut buf_len), 0);
        // IfIndex (+4) == 1, FirstUnicastAddress (+24) != 0, IfType (+100) == 6, OperStatus (+104) == 1.
        assert_eq!(u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]), 1);
        let unicast_ptr = u64::from_le_bytes([
            buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
        ]);
        assert_ne!(unicast_ptr, 0);
        assert_eq!(u32::from_le_bytes([buf[100], buf[101], buf[102], buf[103]]), 6);
        assert_eq!(u32::from_le_bytes([buf[104], buf[105], buf[106], buf[107]]), 1);
        let dns_srv_ptr = u64::from_le_bytes([
            buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
        ]);
        let dns_suffix_ptr = u64::from_le_bytes([
            buf[56], buf[57], buf[58], buf[59], buf[60], buf[61], buf[62], buf[63],
        ]);
        assert_ne!(dns_srv_ptr, 0);
        assert_ne!(dns_suffix_ptr, 0);
    }
}

#[test]
fn shell32_command_line_to_argv_w_handles_escaped_json_quotes() {
    let cmd = r#""D:\App\browser.exe" --proxy ch-1 "{\"path\":\".\\a.dll\",\"dir\":\"D:\\x\\y\"}" "trail\\" "" plain"#;
    let args = parse_windows_command_line_argv(cmd);
    assert_eq!(
        args,
        alloc::vec![
            r"D:\App\browser.exe",
            "--proxy",
            "ch-1",
            r#"{"path":".\\a.dll","dir":"D:\\x\\y"}"#,
            r"trail\",
            "",
            "plain",
        ]
    );
}

#[test]
fn advapi32_registry_persists_to_disk_and_enumerates_values_and_subkeys() {
    let pid = crate::platform::syscall::sys_getpid();
    let path = alloc::format!("/tmp/win64_reg_test_{pid}.bin");
    let mut path_nul = path.as_bytes().to_vec();
    path_nul.push(0);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &path_nul, 0);

    configure_registry_backing_file(path.as_bytes());
    let mut hkey = 0u64;
    let sub_w = utf8_to_utf16le("Software\\PersistTest\\App\0");
    assert_eq!(
        advapi32_reg_create_key_w(0x8000_0001, sub_w.as_ptr(), &mut hkey),
        ERROR_SUCCESS
    );
    let lang_name = utf8_to_utf16le("Language_h1234\0");
    let lang_val = 2u32.to_le_bytes();
    assert_eq!(
        advapi32_reg_set_value_ex_w(hkey, lang_name.as_ptr(), 0, 4, lang_val.as_ptr(), 4),
        ERROR_SUCCESS
    );

    // Simulasikan restart proses: kosongkan store in-memory lalu muat ulang dari file backing.
    REG_STORE.lock().clear();
    configure_registry_backing_file(path.as_bytes());

    let mut reopened = 0u64;
    assert_eq!(
        advapi32_reg_open_key_ex_w(0x8000_0001, sub_w.as_ptr(), 0, 0, &mut reopened),
        ERROR_SUCCESS
    );
    assert_ne!(reopened, 0);

    // RegQueryInfoKeyW wajib melaporkan 1 value dan max value len = 4.
    let (mut subkeys, mut max_sub, mut max_cls, mut values, mut max_vname, mut max_vlen) =
        (99u32, 99u32, 99u32, 99u32, 99u32, 99u32);
    assert_eq!(
        advapi32_reg_query_info_key_w(
            reopened,
            0,
            0,
            0,
            &mut subkeys,
            &mut max_sub,
            &mut max_cls,
            &mut values,
            &mut max_vname,
            &mut max_vlen,
        ),
        ERROR_SUCCESS
    );
    assert_eq!(values, 1, "RegQueryInfoKeyW must report 1 persisted value");
    assert_eq!(max_vlen, 4);

    // RegEnumValueW wajib mengembalikan nama UTF-16 "Language_h1234" dan data DWORD=2.
    let mut name_buf = [0u16; 64];
    let mut cch = 64u32;
    let mut vtype = 0u32;
    let mut vdata = [0u8; 8];
    let mut vcb = 8u32;
    assert_eq!(
        advapi32_reg_enum_value_w(
            reopened,
            0,
            name_buf.as_mut_ptr(),
            &mut cch,
            0,
            &mut vtype,
            vdata.as_mut_ptr(),
            &mut vcb,
        ),
        ERROR_SUCCESS
    );
    let got_name = utf16le_to_utf8(&name_buf[..usize::try_from(cch).unwrap_or(0)]);
    assert_eq!(got_name.as_slice(), b"Language_h1234");
    assert_eq!(vtype, 4);
    assert_eq!(vcb, 4);
    assert_eq!(&vdata[..4], &lang_val);
    // Index 1 harus mengembalikan ERROR_NO_MORE_ITEMS (259).
    cch = 64;
    assert_eq!(
        advapi32_reg_enum_value_w(
            reopened,
            1,
            name_buf.as_mut_ptr(),
            &mut cch,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ),
        259
    );

    configure_registry_backing_file(b"");
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &path_nul, 0);
}

#[test]
fn advapi32_reg_open_key_a_opens_existing_key_and_rejects_missing() {
    let Some(va) = resolve_advapi32_ext_symbol("RegOpenKeyA") else {
        panic!("missing advapi32.dll!RegOpenKeyA");
    };
    // SAFETY: Alamat berasal dari resolver ABI `extern "win64" fn(u64, *const u8, *mut u64) -> u32`.
    let reg_open_key_a: extern "win64" fn(u64, *const u8, *mut u64) -> u32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(va.as_u64()).unwrap_or(0),
        ))
    };
    let mut created = 0u64;
    let sub_w = utf8_to_utf16le("Software\\RegOpenKeyATest\0");
    assert_eq!(
        advapi32_reg_create_key_w(0x8000_0001, sub_w.as_ptr(), &mut created),
        ERROR_SUCCESS
    );
    let mut opened = 0u64;
    assert_eq!(
        reg_open_key_a(0x8000_0001, c"Software\\RegOpenKeyATest".as_ptr().cast(), &mut opened),
        ERROR_SUCCESS
    );
    assert_ne!(opened, 0);
    // Null subkey opens root handle itself.
    let mut self_h = 0u64;
    assert_eq!(reg_open_key_a(0x8000_0001, core::ptr::null(), &mut self_h), ERROR_SUCCESS);
    assert_eq!(self_h, 0x8000_0001);
    // Missing subkey returns ERROR_FILE_NOT_FOUND and zeroes output.
    let mut missing_h = 0xDEADu64;
    assert_eq!(
        reg_open_key_a(0x8000_0001, c"Software\\NoSuchRegOpenKeyA".as_ptr().cast(), &mut missing_h),
        ERROR_FILE_NOT_FOUND
    );
    assert_eq!(missing_h, 0);
}
