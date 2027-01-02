// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `ext_a.rs`.

use windows_runtime::symbols::SymbolRegistry;

use portable_executable::SymbolLookup;
use super::*;

#[test]
fn os_ext_a_execution_state_strcmp_w_and_all_79_os_symbols_resolve() {
    // Reset dan uji SetThreadExecutionState.
    let _ = k32_set_thread_execution_state(0x8000_0000);
    assert_eq!(k32_set_thread_execution_state(0x8000_0003), 0x8000_0000);
    assert_eq!(k32_set_thread_execution_state(0), 0x8000_0003);
    assert_eq!(k32_set_thread_execution_state(0x8000_0000), 0x8000_0003);

    let a: [u16; 4] = [b'A'.into(), b'b'.into(), b'c'.into(), 0];
    let b: [u16; 4] = [b'a'.into(), b'b'.into(), b'c'.into(), 0];
    assert_eq!(shlwapi_str_cmp_w(a.as_ptr(), a.as_ptr()), 0);
    assert!(shlwapi_str_cmp_w(a.as_ptr(), b.as_ptr()) < 0);

    let file: [u16; 8] = [
        b'f'.into(),
        b'o'.into(),
        b'o'.into(),
        b'.'.into(),
        b'd'.into(),
        b'l'.into(),
        b'l'.into(),
        0,
    ];
    let pat: [u16; 6] = [b'*'.into(), b'.'.into(), b'd'.into(), b'l'.into(), b'l'.into(), 0];
    assert_eq!(shlwapi_path_match_spec_w(file.as_ptr(), pat.as_ptr()), 1);

    // Uji pointer UTF-16LE ber-offset ganjil (unaligned) agar bebas UB pada `PathMatchSpecW`.
    let mut unaligned_file = [0u8; 32];
    for (idx, unit) in file.iter().enumerate() {
        let b = unit.to_le_bytes();
        unaligned_file[1 + idx * 2] = b[0];
        unaligned_file[1 + idx * 2 + 1] = b[1];
    }
    let mut unaligned_pat = [0u8; 32];
    for (idx, unit) in pat.iter().enumerate() {
        let b = unit.to_le_bytes();
        unaligned_pat[1 + idx * 2] = b[0];
        unaligned_pat[1 + idx * 2 + 1] = b[1];
    }
    // SAFETY: Buffer `[u8; 32]` valid di stack; offset ganjil 1 sengaja menguji jalur unaligned.
    let file_odd = unsafe { unaligned_file.as_ptr().add(1).cast::<u16>() };
    // SAFETY: Buffer `[u8; 32]` valid di stack; offset ganjil 1 sengaja menguji jalur unaligned.
    let pat_odd = unsafe { unaligned_pat.as_ptr().add(1).cast::<u16>() };
    assert_eq!(shlwapi_path_match_spec_w(file_odd, pat_odd), 1);

    assert_eq!(k32_lstrlen_a(c"hello".as_ptr().cast::<u8>()), 5);
    let mut prod = 0u32;
    assert_eq!(k32_get_product_info(10, 0, 0, 0, &mut prod), 1);
    assert_eq!(prod, 0x30);

    let mut srw = SrwLockLayout {
        state: core::sync::atomic::AtomicU32::new(0),
        reserved: core::sync::atomic::AtomicU32::new(0),
    };
    assert_eq!(k32_try_acquire_srw_lock_shared(&mut srw), 1);
    // SAFETY: `srw` valid lokal 8 byte.
    unsafe { SrwLockLayout::release_shared(&mut srw) };
    // SAFETY: `srw` valid lokal 8 byte.
    unsafe { SrwLockLayout::acquire_exclusive(&mut srw) };
    assert_eq!(k32_try_acquire_srw_lock_shared(&mut srw), 0);
    // SAFETY: `srw` valid lokal 8 byte.
    unsafe { SrwLockLayout::release_exclusive(&mut srw) };

    let mut buf = [0u16; 64];
    let mut len = 64u32;
    let ue_va = resolve_userenv_symbol(SymbolLookup::Name("GetUserProfileDirectoryW"))
        .unwrap_or_else(|| panic!("missing GetUserProfileDirectoryW"));
    // SAFETY: Alamat berasal dari resolver `userenv.dll` ber-ABI `extern "win64"`.
    let ue_get: extern "win64" fn(u64, *mut u16, *mut u32) -> i32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(ue_va.as_u64()).unwrap_or(0),
        ))
    };
    assert_eq!(ue_get(0, buf.as_mut_ptr(), &mut len), 1);
    assert!(len > 10);

    let reg = SymbolRegistry::crt_plugins();
    let mut resolved = 0usize;
    for entry in reg.entries() {
        let va = match entry.library {
            "secur32.dll" => resolve_secur32_symbol(SymbolLookup::Name(entry.name)),
            "userenv.dll" => resolve_userenv_symbol(SymbolLookup::Name(entry.name)),
            "wininet.dll" => resolve_wininet_symbol(SymbolLookup::Name(entry.name)),
            "cfgmgr32.dll" => resolve_cfgmgr32_symbol(SymbolLookup::Name(entry.name)),
            "kernel32.dll" => resolve_kernel32_ext_a_symbol(entry.name),
            "advapi32.dll" => resolve_advapi32_compat_symbol(entry.name),
            "bcrypt.dll" => resolve_bcrypt_compat_symbol(entry.name),
            "crypt32.dll" => resolve_crypt32_compat_symbol(entry.name),
            "dbghelp.dll" => resolve_dbghelp_compat_symbol(entry.name),
            "shlwapi.dll" => resolve_shlwapi_compat_symbol(entry.name),
            "ws2_32.dll" => resolve_ws2_32_compat_symbol(entry.name),
            _ => continue,
        };
        if let Some(addr) = va {
            assert_ne!(addr.as_u64(), 0, "null handler for {}!{}", entry.library, entry.name);
            resolved += 1;
        }
    }
    assert_eq!(resolved, 79);
}

#[test]
fn proc_thread_attribute_list_stores_explicit_handle_list() {
    extern crate alloc;
    let mut size = 0u64;
    assert_eq!(
        k32_initialize_proc_thread_attribute_list(core::ptr::null_mut(), 1, 0, &mut size),
        0
    );
    assert!(size > 0);
    let mut buf = alloc::vec![0u8; usize::try_from(size).unwrap_or(0)];
    assert_eq!(
        k32_initialize_proc_thread_attribute_list(buf.as_mut_ptr(), 1, 0, &mut size),
        1
    );
    let handles = [0x4u64, 0x10u64, 0x18u64];
    assert_eq!(
        k32_update_proc_thread_attribute(
            buf.as_mut_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_ptr().cast(),
            u64::try_from(core::mem::size_of_val(&handles)).unwrap_or(0),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ),
        1
    );
    let got = read_handle_list_from_attr_list(buf.as_mut_ptr().addr() as u64);
    assert_eq!(got.as_deref(), Some(handles.as_slice()));
    k32_delete_proc_thread_attribute_list(buf.as_mut_ptr().addr() as u64);
    assert_eq!(read_handle_list_from_attr_list(buf.as_mut_ptr().addr() as u64), None);
}

#[test]
fn secur32_init_security_interface_returns_valid_function_table() {
    let Some(init_a_va) = resolve_secur32_symbol(SymbolLookup::Name("InitSecurityInterfaceA"))
    else {
        panic!("InitSecurityInterfaceA must resolve via secur32.dll");
    };
    let Some(init_w_va) = resolve_secur32_symbol(SymbolLookup::Name("InitSecurityInterfaceW"))
    else {
        panic!("InitSecurityInterfaceW must resolve via secur32.dll");
    };
    // SAFETY: Kedua alamat berasal dari resolver `secur32.dll` ber-ABI `extern "win64"`.
    let (init_a, init_w) = unsafe {
        (
            core::mem::transmute::<*const (), extern "win64" fn() -> *const u64>(
                core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(init_a_va.as_u64()).unwrap_or(0),
                ),
            ),
            core::mem::transmute::<*const (), extern "win64" fn() -> *const u64>(
                core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(init_w_va.as_u64()).unwrap_or(0),
                ),
            ),
        )
    };
    let tbl_a = init_a();
    let tbl_w = init_w();
    assert!(!tbl_a.is_null(), "InitSecurityInterfaceA must return non-null table");
    assert!(!tbl_w.is_null(), "InitSecurityInterfaceW must return non-null table");

    // SAFETY: `tbl_a` adalah tabel statis `SecurityFunctionTableA` yang valid hingga akhir proses.
    unsafe {
        // Offset 0x00: dwVersion = 1 (SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION)
        assert_eq!(tbl_a.cast::<u32>().read(), 1);
        // Offset 0x18 (slot 3): AcquireCredentialsHandleA harus non-null dan mengembalikan SEC_E_UNSUPPORTED_FUNCTION
        let acquire_ptr = tbl_a.add(3).read();
        assert_ne!(acquire_ptr, 0, "AcquireCredentialsHandle slot (+0x18) must be non-null");
        let acquire_fn = core::mem::transmute::<*const (), extern "win64" fn() -> u32>(
            core::ptr::with_exposed_provenance::<()>(
                usize::try_from(acquire_ptr).unwrap_or(0),
            ),
        );
        assert_eq!(acquire_fn(), 0x8009_0302);
        // Offset 0x80 (slot 16): FreeContextBuffer harus mengembalikan SEC_E_OK (0)
        let free_buf_ptr = tbl_a.add(16).read();
        assert_ne!(free_buf_ptr, 0, "FreeContextBuffer slot (+0x80) must be non-null");
        let free_buf_fn = core::mem::transmute::<*const (), extern "win64" fn() -> u32>(
            core::ptr::with_exposed_provenance::<()>(
                usize::try_from(free_buf_ptr).unwrap_or(0),
            ),
        );
        assert_eq!(free_buf_fn(), 0);
    }
}

#[test]
fn cfgmgr32_delay_load_symbols_resolve_cleanly() {
    for sym in [
        "CM_Get_DevNode_PropertyW",
        "CM_Get_Device_IDW",
        "CM_Get_Parent",
        "CM_Locate_DevNodeW",
    ] {
        assert!(
            resolve_cfgmgr32_symbol(SymbolLookup::Name(sym)).is_some(),
            "missing cfgmgr32.dll delay-load export: {sym}"
        );
    }
}
