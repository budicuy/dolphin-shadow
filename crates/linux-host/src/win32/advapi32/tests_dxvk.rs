// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `ntdll.dll`, `advapi32.dll`, `setupapi.dll`, dan `version.dll` dasar.

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::symbols::SymbolRegistry;
use super::dxvk_base::*;
use crate::win32::ntdll::*;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;

use smallvec::SmallVec;


#[test]
fn dxvk_support_api_covers_all_thirteen_advapi_setupapi_version_symbols_uniquely() {
    let mut seen = SmallVec::<[VirtualAddress; 16]>::new();
    for entry in SymbolRegistry::dxvk_prep().entries() {
        if matches!(entry.library, "advapi32.dll" | "setupapi.dll" | "version.dll") {
            let Some(addr) = handler_address(entry.id) else {
                panic!("missing handler for {}!{}", entry.library, entry.name);
            };
            assert_ne!(addr.as_u64(), 0);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
    }
    assert_eq!(seen.len(), 13);
}

#[test]
fn dxvk_support_api_luid_monotonic_and_registry_missing_key_returns_not_found() {
    let mut l1 = LuidLayout::default();
    let mut l2 = LuidLayout::default();
    assert_eq!(advapi32_allocate_locally_unique_id(&mut l1), 1);
    assert_eq!(advapi32_allocate_locally_unique_id(&mut l2), 1);
    assert_ne!(l1, l2);

    let mut hkey = 0x1234u64;
    assert_eq!(
        advapi32_reg_open_key_ex_a(
            0,
            c"SOFTWARE\\Test".as_ptr().cast::<u8>(),
            0,
            0,
            &mut hkey
        ),
        ERROR_FILE_NOT_FOUND
    );
    assert_eq!(hkey, 0);
    assert_eq!(
        setupapi_get_class_devs_w(core::ptr::null(), core::ptr::null(), 0, 0),
        INVALID_HANDLE_VALUE
    );
    assert_eq!(
        version_get_file_version_info_size_a(
            c"dxgi.dll".as_ptr().cast::<u8>(),
            core::ptr::null_mut()
        ),
        0
    );
}

#[test]
fn dxvk_support_api_ntdll_rtl_dll_shutdown_in_progress_reflects_flag() {
    set_process_shutdown_in_progress(false);
    let addr = resolve_ntdll_symbol(SymbolLookup::Name("RtlDllShutdownInProgress"));
    assert!(addr.is_some());
    assert!(resolve_ntdll_symbol(SymbolLookup::Name("DoesNotExist")).is_none());
    let ptr = core::ptr::with_exposed_provenance::<()>(
        usize::try_from(addr.map_or(0, |a| a.as_u64())).unwrap_or(0),
    );
    // SAFETY: `resolve_ntdll_symbol` mengembalikan `extern "win64" fn() -> u8`.
    let f: extern "win64" fn() -> u8 = unsafe { core::mem::transmute(ptr) };
    assert_eq!(f(), 0);
    set_process_shutdown_in_progress(true);
    assert_eq!(f(), 1);
    set_process_shutdown_in_progress(false);
}

#[test]
fn dxvk_support_api_nt_query_information_thread_handles_common_classes() {
    let mut tctx = match crate::runtime::thread::ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext alloc failed: {err:?}"),
    };
    let tctx_ptr = core::ptr::from_mut(&mut tctx);
    tctx.set_host_context_ptr(tctx_ptr);
    assert_eq!(tctx.install_gs(), Ok(()));
    let mut tcb = match crate::runtime::thread::ThreadControlBlock::new_for_main_thread(
        windows_runtime::core::nt_types::ThreadObjectId(1),
        windows_runtime::sync::ntsync::NtSyncObjectId(1),
        windows_runtime::core::nt_types::ThreadId(crate::platform::syscall::sys_gettid()),
        0x7FFF_0000,
        0x7FFF_1000,
    ) {
        Ok(cb) => cb,
        Err(err) => panic!("TCB alloc failed: {err:?}"),
    };
    tctx.set_control_block_ptr(tcb.cast::<u8>().as_ptr());

    let mut buf = [0xAAu8; 64];
    let mut ret_len = 0u32;
    assert_eq!(
        ntdll_nt_query_information_thread(u64::MAX - 1, 0, buf.as_mut_ptr(), 48, &mut ret_len),
        0
    );
    assert_eq!(ret_len, 48);
    assert_eq!(
        ntdll_nt_query_information_thread(u64::MAX - 1, 9, buf.as_mut_ptr(), 8, &mut ret_len),
        0
    );
    assert_eq!(ret_len, 8);
    assert_eq!(
        ntdll_nt_query_information_thread(u64::MAX - 1, 16, buf.as_mut_ptr(), 4, &mut ret_len),
        0
    );
    assert_eq!(ret_len, 4);
    assert_eq!(
        ntdll_nt_query_information_thread(u64::MAX - 1, 17, buf.as_mut_ptr(), 1, &mut ret_len),
        0
    );
    assert_eq!(ret_len, 1);
    assert_eq!(buf[0], 0);
    assert_eq!(
        ntdll_nt_query_information_thread(u64::MAX - 1, 999, buf.as_mut_ptr(), 8, &mut ret_len),
        0xC000_0003
    );
    let _ = &mut tcb;
    tctx.clear_host_context_ptr();
    tctx.reset_gs();
}

#[test]
fn dxvk_support_api_ntdll_anti_emulation_version_delay_and_no_rtl_decode_pointer() {
    // KRITIS: `RtlDecodePointer` TIDAK boleh diekspor di `ntdll.dll`.
    assert!(resolve_ntdll_symbol(SymbolLookup::Name("RtlDecodePointer")).is_none());

    let resolve_nt = |name: &str| {
        let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name(name)) else {
            panic!("missing ntdll.dll!{name}");
        };
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    };

    // Pasang ThreadContext + ThreadControlBlock nyata agar class 0/9/17 memakai TCB.
    let mut tctx = match crate::runtime::thread::ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext alloc failed: {err:?}"),
    };
    let tctx_ptr = core::ptr::from_mut(&mut tctx);
    tctx.set_host_context_ptr(tctx_ptr);
    assert_eq!(tctx.install_gs(), Ok(()));
    let mut tcb = match crate::runtime::thread::ThreadControlBlock::new_for_main_thread(
        windows_runtime::core::nt_types::ThreadObjectId(1),
        windows_runtime::sync::ntsync::NtSyncObjectId(1),
        windows_runtime::core::nt_types::ThreadId(crate::platform::syscall::sys_gettid()),
        0x7FFF_0000,
        0x7FFF_1000,
    ) {
        Ok(cb) => cb,
        Err(err) => panic!("TCB alloc failed: {err:?}"),
    };
    // SAFETY: `tcb` hidup selama fungsi test ini.
    unsafe {
        tcb.as_ref().set_win32_start_address(0x1_4000_1234);
        tcb.as_ref().set_teb_base(tctx.teb().self_pointer);
        tctx.set_control_block_ptr(tcb.cast::<u8>().as_ptr());
    }

    // SAFETY: Memanggil fungsi `extern "win64"` dari `resolve_ntdll_symbol`.
    unsafe {
        let set_qit: extern "win64" fn(u64, u32, *const u8, u32) -> u32 =
            core::mem::transmute(resolve_nt("NtSetInformationThread"));
        // Class 17 menolak panjang non-nol (`STATUS_INFO_LENGTH_MISMATCH`), handle invalid, dan menerima (null, 0).
        assert_eq!(set_qit(u64::MAX - 1, 17, core::ptr::null(), 4), 0xC000_0004);
        assert_eq!(set_qit(0xDEAD_BEEF, 17, core::ptr::null(), 0), 0xC000_0008);
        assert_eq!(set_qit(u64::MAX - 1, 17, core::ptr::null(), 0), 0);

        let mut buf = [0u8; 48];
        let mut ret_len = 0u32;
        // Class 0 (ThreadBasicInformation) -> TebBaseAddress non-zero.
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 0, buf.as_mut_ptr(), 48, &mut ret_len),
            0
        );
        let teb_out = u64::from_le_bytes([buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]);
        assert_eq!(teb_out, tctx.teb().self_pointer);
        // Class 9 (Win32StartAddress).
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 9, buf.as_mut_ptr(), 8, &mut ret_len),
            0
        );
        let start_out = u64::from_le_bytes([buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]]);
        assert_eq!(start_out, 0x1_4000_1234);
        // Class 17 pada NtQueryInformationThread wajib menolak len != 1 (bukan hanya len < 1).
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 17, buf.as_mut_ptr(), 4, &mut ret_len),
            0xC000_0004
        );
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 17, buf.as_mut_ptr(), 1, &mut ret_len),
            0
        );
        assert_eq!(buf[0], 1);
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 20, buf.as_mut_ptr(), 4, &mut ret_len),
            0
        );

        let _ = &mut tcb;
        tctx.clear_host_context_ptr();
        tctx.reset_gs();
        let rtl_get_ver: extern "win64" fn(*mut u8) -> u32 =
            core::mem::transmute(resolve_nt("RtlGetVersion"));
        let mut ver_buf = [0u8; 284];
        ver_buf[0..4].copy_from_slice(&284u32.to_le_bytes());
        assert_eq!(rtl_get_ver(ver_buf.as_mut_ptr()), 0);
        assert_eq!(u32::from_le_bytes([ver_buf[4], ver_buf[5], ver_buf[6], ver_buf[7]]), 10);

        let rtl_nums: extern "win64" fn(*mut u32, *mut u32, *mut u32) =
            core::mem::transmute(resolve_nt("RtlGetNtVersionNumbers"));
        let (mut maj, mut min, mut bld) = (0u32, 0u32, 0u32);
        rtl_nums(&mut maj, &mut min, &mut bld);
        assert_eq!((maj, min, bld & 0xFFFF), (10, 0, 19045));

        let nt_delay: extern "win64" fn(u8, *const i64) -> u32 =
            core::mem::transmute(resolve_nt("NtDelayExecution"));
        let one_ms = -10_000i64;
        assert_eq!(nt_delay(0, &one_ms), 0);

        let ldr_reg: extern "win64" fn(u32, u64, u64, *mut u64) -> u32 =
            core::mem::transmute(resolve_nt("LdrRegisterDllNotification"));
        let ldr_unreg: extern "win64" fn(u64) -> u32 =
            core::mem::transmute(resolve_nt("LdrUnregisterDllNotification"));
        let mut cookie = 0u64;
        assert_eq!(ldr_reg(0, 0, 0, &mut cookie), 0);
        assert_ne!(cookie, 0);
        assert_eq!(ldr_unreg(cookie), 0);

        for sym in [
            "RtlVerifyVersionInfo",
            "DbgBreakPoint",
            "__C_specific_handler",
            "RtlAddVectoredExceptionHandler",
            "RtlRemoveVectoredExceptionHandler",
        ] {
            let _ = resolve_nt(sym);
        }
    }
}

#[test]
fn compat_ntdll_key_and_stack_apis_return_safe_status() {
    let resolve_nt = |name: &str| {
        let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name(name)) else {
            panic!("missing ntdll.dll!{name}");
        };
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    };
    // SAFETY: Seluruh alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
    unsafe {
        let rtl_bt: extern "win64" fn(u32, u32, *mut u64, *mut u32) -> u16 =
            core::mem::transmute(resolve_nt("RtlCaptureStackBackTrace"));
        let mut hash = 0xCAFEu32;
        assert_eq!(rtl_bt(0, 8, core::ptr::null_mut(), &mut hash), 0);
        assert_eq!(hash, 0);

        let nt_create_key: extern "win64" fn(*mut u64, u32, *const u8, u32, *const u8, u32, *mut u32) -> u32 =
            core::mem::transmute(resolve_nt("NtCreateKey"));
        let mut hkey = 0x1234u64;
        assert_eq!(
            nt_create_key(&mut hkey, 0, core::ptr::null(), 0, core::ptr::null(), 0, core::ptr::null_mut()),
            0xC000_0034
        );
        assert_eq!(hkey, 0);

        let nt_open_key_ex: extern "win64" fn(*mut u64, u32, *const u8, u32) -> u32 =
            core::mem::transmute(resolve_nt("NtOpenKeyEx"));
        hkey = 0x5678;
        assert_eq!(nt_open_key_ex(&mut hkey, 0, core::ptr::null(), 0), 0xC000_0034);
        assert_eq!(hkey, 0);

        let nt_query_key: extern "win64" fn(u64, u32, *mut u8, u32, *mut u32) -> u32 =
            core::mem::transmute(resolve_nt("NtQueryKey"));
        let mut ret_len = 99u32;
        assert_eq!(nt_query_key(0, 0, core::ptr::null_mut(), 0, &mut ret_len), 0xC000_0008);
        assert_eq!(ret_len, 0);

        let nt_enum_key: extern "win64" fn(u64, u32, u32, *mut u8, u32, *mut u32) -> u32 =
            core::mem::transmute(resolve_nt("NtEnumerateKey"));
        ret_len = 77;
        assert_eq!(nt_enum_key(0, 0, 0, core::ptr::null_mut(), 0, &mut ret_len), 0xC000_0008);
        assert_eq!(ret_len, 0);

        let nt_query_val: extern "win64" fn(u64, *const u8, u32, *mut u8, u32, *mut u32) -> u32 =
            core::mem::transmute(resolve_nt("NtQueryValueKey"));
        ret_len = 66;
        assert_eq!(
            nt_query_val(0, core::ptr::null(), 0, core::ptr::null_mut(), 0, &mut ret_len),
            0xC000_0008
        );
        assert_eq!(ret_len, 0);

        let nt_set_val: extern "win64" fn(u64, *const u8, u32, u32, *const u8, u32) -> u32 =
            core::mem::transmute(resolve_nt("NtSetValueKey"));
        assert_eq!(nt_set_val(0, core::ptr::null(), 0, 1, core::ptr::null(), 0), 0xC000_0008);

        let nt_del_key: extern "win64" fn(u64) -> u32 =
            core::mem::transmute(resolve_nt("NtDeleteKey"));
        assert_eq!(nt_del_key(0), 0xC000_0008);

        let nt_close: extern "win64" fn(u64) -> u32 =
            core::mem::transmute(resolve_nt("NtClose"));
        assert_eq!(nt_close(0), 0xC000_0008);

        let fmt_key: extern "win64" fn(*mut u8) -> u32 =
            core::mem::transmute(resolve_nt("RtlFormatCurrentUserKeyPath"));
        let mut us_buf = [0xAAu8; 16];
        assert_eq!(fmt_key(us_buf.as_mut_ptr()), 0xC000_0002);
        assert_eq!(us_buf, [0u8; 16]);

        let free_us: extern "win64" fn(*mut u8) =
            core::mem::transmute(resolve_nt("RtlFreeUnicodeString"));
        let mut us_buf2 = [0xBBu8; 16];
        free_us(us_buf2.as_mut_ptr());
        assert_eq!(&us_buf2[..4], &[0u8; 4]);
    }
}

#[test]
fn compat_advapi32_acl_helpers_obey_win32_layouts() {
    let resolve = |name: &str| {
        let Some(va) = resolve_advapi32_symbol(SymbolLookup::Name(name)) else {
            panic!("missing advapi32.dll!{name}");
        };
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    };
    // SAFETY: Alamat berasal dari `resolve_advapi32_symbol` ber-ABI `extern "win64"`.
    unsafe {
        let init_acl: extern "win64" fn(*mut u8, u32, u32) -> i32 =
            core::mem::transmute(resolve("InitializeAcl"));
        let mut acl = [0xFFu8; 32];
        assert_eq!(init_acl(core::ptr::null_mut(), 32, 2), 0);
        assert_eq!(init_acl(acl.as_mut_ptr(), 4, 2), 0);
        assert_eq!(init_acl(acl.as_mut_ptr(), 32, 2), 1);
        assert_eq!(acl[0], 2);
        assert_eq!(u16::from_le_bytes([acl[2], acl[3]]), 32);

        let init_sd: extern "win64" fn(*mut u8, u32) -> i32 =
            core::mem::transmute(resolve("InitializeSecurityDescriptor"));
        let mut sd = [0xFFu8; 40];
        assert_eq!(init_sd(sd.as_mut_ptr(), 2), 0);
        assert_eq!(init_sd(sd.as_mut_ptr(), 1), 1);
        assert_eq!(sd[0], 1);

        let set_dacl: extern "win64" fn(*mut u8, i32, *const u8, i32) -> i32 =
            core::mem::transmute(resolve("SetSecurityDescriptorDacl"));
        assert_eq!(set_dacl(sd.as_mut_ptr(), 1, acl.as_ptr(), 0), 1);
        assert_ne!(u16::from_le_bytes([sd[2], sd[3]]) & 0x0004, 0);

        let add_ace: extern "win64" fn(*mut u8, u32, u32, *const u8) -> i32 =
            core::mem::transmute(resolve("AddAccessAllowedAce"));
        assert_eq!(add_ace(acl.as_mut_ptr(), 2, 0x1000_0000, core::ptr::null()), 1);

        let add_ace_ex: extern "win64" fn(*mut u8, u32, u32, u32, *const u8) -> i32 =
            core::mem::transmute(resolve("AddAccessAllowedAceEx"));
        assert_eq!(
            add_ace_ex(acl.as_mut_ptr(), 2, 0, 0x1000_0000, core::ptr::null()),
            1
        );

        let get_sid_len: extern "win64" fn(*const u8) -> u32 =
            core::mem::transmute(resolve("GetLengthSid"));
        let sid = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
        assert_eq!(get_sid_len(core::ptr::null()), 0);
        assert_eq!(get_sid_len(sid.as_ptr()), 16);

        let is_valid_sid: extern "win64" fn(*const u8) -> i32 =
            core::mem::transmute(resolve("IsValidSid"));
        assert_eq!(is_valid_sid(core::ptr::null()), 0);
        assert_eq!(is_valid_sid(sid.as_ptr()), 1);
        let bad_sid = [2u8, 2, 0, 0, 0, 0, 0, 5];
        assert_eq!(is_valid_sid(bad_sid.as_ptr()), 0);

        let get_obj_sec: extern "win64" fn(u64, u32, *mut u8, u32, *mut u32) -> i32 =
            core::mem::transmute(resolve("GetKernelObjectSecurity"));
        let mut needed = 0u32;
        let mut sec_buf = [0xFFu8; 40];
        assert_eq!(get_obj_sec(1, 4, core::ptr::null_mut(), 0, &mut needed), 0);
        assert_eq!(needed, 40);
        assert_eq!(get_obj_sec(1, 4, sec_buf.as_mut_ptr(), 40, &mut needed), 1);
        assert_eq!(sec_buf[0], 1);

        let equal_sid: extern "win64" fn(*const u8, *const u8) -> i32 =
            core::mem::transmute(resolve("EqualSid"));
        assert_eq!(equal_sid(sid.as_ptr(), sid.as_ptr()), 1);
        assert_eq!(equal_sid(sid.as_ptr(), core::ptr::null()), 0);

        let copy_sid: extern "win64" fn(u32, *mut u8, *const u8) -> i32 =
            core::mem::transmute(resolve("CopySid"));
        let mut sid_copy = [0u8; 16];
        assert_eq!(copy_sid(8, sid_copy.as_mut_ptr(), sid.as_ptr()), 0);
        assert_eq!(copy_sid(16, sid_copy.as_mut_ptr(), sid.as_ptr()), 1);
        assert_eq!(sid_copy, sid);

        let sub_cnt: extern "win64" fn(*const u8) -> *const u8 =
            core::mem::transmute(resolve("GetSidSubAuthorityCount"));
        assert_eq!(*sub_cnt(sid.as_ptr()), 2);

        let sub_auth: extern "win64" fn(*const u8, u32) -> *const u32 =
            core::mem::transmute(resolve("GetSidSubAuthority"));
        assert_eq!(*sub_auth(sid.as_ptr(), 0), 32);
        assert_eq!(*sub_auth(sid.as_ptr(), 1), 0x220);

        let get_sacl: extern "win64" fn(*const u8, *mut i32, *mut *const u8, *mut i32) -> i32 =
            core::mem::transmute(resolve("GetSecurityDescriptorSacl"));
        let mut present = -1i32;
        let mut defaulted = -1i32;
        let mut sacl_ptr = core::ptr::null();
        assert_eq!(
            get_sacl(core::ptr::null(), &mut present, &mut sacl_ptr, &mut defaulted),
            0
        );
        assert_eq!(
            get_sacl(sec_buf.as_ptr(), &mut present, &mut sacl_ptr, &mut defaulted),
            1
        );
        assert_eq!(present, 1);
        assert_eq!(defaulted, 0);
        assert_eq!(sacl_ptr, sec_buf.as_ptr().add(20));
        assert_eq!(*sacl_ptr, 2); // ACL_REVISION
        assert_eq!(u16::from_le_bytes([*sacl_ptr.add(4), *sacl_ptr.add(5)]), 0); // AceCount = 0

        // SD without SE_SACL_PRESENT still returns TRUE with present=0 and null SACL.
        let no_sacl_sd = [1u8, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            get_sacl(no_sacl_sd.as_ptr(), &mut present, &mut sacl_ptr, &mut defaulted),
            1
        );
        assert_eq!(present, 0);
        assert!(sacl_ptr.is_null());
    }
}

#[test]
fn compat_ntdll_query_section_reports_real_mapping_size() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let lock = crate::runtime::sync_primitives::FutexLock::new(
        crate::win32::kernel32::tests::make_test_state_for_sibling(),
    );
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name("NtQuerySection")) else {
        panic!("missing ntdll.dll!NtQuerySection");
    };
    // SAFETY: Alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
    unsafe {
        let nt_query_section: extern "win64" fn(u64, u32, *mut u8, usize, *mut usize) -> u32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va.as_u64()).unwrap_or(0),
            ));
        let h_shm = crate::win32::kernel32::k32_create_file_mapping_w(
            u64::MAX,
            0,
            0x04,
            0,
            8192,
            core::ptr::null(),
        );
        assert_ne!(h_shm, 0);
        let mut buf = [0xFFu8; 24];
        let mut ret_len = 0usize;
        // Buffer too small -> STATUS_INFO_LENGTH_MISMATCH (0xC000_0004).
        assert_eq!(
            nt_query_section(h_shm, 0, buf.as_mut_ptr(), 8, &mut ret_len),
            0xC000_0004
        );
        // Invalid handle -> STATUS_INVALID_HANDLE (0xC000_0008).
        assert_eq!(
            nt_query_section(0, 0, buf.as_mut_ptr(), 24, &mut ret_len),
            0xC000_0008
        );
        // Valid SectionBasicInformation -> BaseAddress=0, Attributes=SEC_COMMIT, MaximumSize=8192.
        assert_eq!(
            nt_query_section(h_shm, 0, buf.as_mut_ptr(), 24, &mut ret_len),
            0
        );
        assert_eq!(ret_len, 24);
        assert_eq!(u64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8])), 0);
        assert_eq!(
            u32::from_le_bytes(buf[8..12].try_into().unwrap_or([0; 4])),
            0x0800_0000
        );
        assert_eq!(
            i64::from_le_bytes(buf[16..24].try_into().unwrap_or([0; 8])),
            8192
        );
        let _ = crate::win32::kernel32::win64_close_handle(h_shm);
    }
}

#[test]
fn ntdll_growable_function_table_lifecycle_succeeds() {
    let Some(add_va) = resolve_ntdll_symbol(SymbolLookup::Name("RtlAddGrowableFunctionTable"))
    else {
        panic!("missing ntdll.dll!RtlAddGrowableFunctionTable");
    };
    let Some(grow_va) = resolve_ntdll_symbol(SymbolLookup::Name("RtlGrowFunctionTable")) else {
        panic!("missing ntdll.dll!RtlGrowFunctionTable");
    };
    let Some(del_va) =
        resolve_ntdll_symbol(SymbolLookup::Name("RtlDeleteGrowableFunctionTable"))
    else {
        panic!("missing ntdll.dll!RtlDeleteGrowableFunctionTable");
    };
    // SAFETY: Ketiga alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
    unsafe {
        let add_fn: extern "win64" fn(*mut u64, *const u8, u32, u32, u64, u64) -> u32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(add_va.as_u64()).unwrap_or(0),
            ));
        let grow_fn: extern "win64" fn(u64, u32) =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(grow_va.as_u64()).unwrap_or(0),
            ));
        let del_fn: extern "win64" fn(u64) =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(del_va.as_u64()).unwrap_or(0),
            ));

        let dummy_rf = [0u8; 24];
        let mut handle = 0u64;
        assert_eq!(
            add_fn(core::ptr::null_mut(), dummy_rf.as_ptr(), 1, 2, 0x1000, 0x2000),
            0xC000_000D
        );
        assert_eq!(
            add_fn(&mut handle, dummy_rf.as_ptr(), 3, 2, 0x1000, 0x2000),
            0xC000_000D
        );
        assert_eq!(
            add_fn(&mut handle, dummy_rf.as_ptr(), 1, 2, 0x2000, 0x1000),
            0xC000_000D
        );
        assert_eq!(
            add_fn(&mut handle, dummy_rf.as_ptr(), 1, 2, 0x1000, 0x2000),
            0
        );
        assert_ne!(handle, 0);
        grow_fn(handle, 2);
        del_fn(handle);
    }
}

#[test]
fn ntdll_query_object_reports_readonly_vs_readwrite_file_access() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let lock = crate::runtime::sync_primitives::FutexLock::new(
        crate::win32::kernel32::tests::make_test_state_for_sibling(),
    );
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name("NtQueryObject")) else {
        panic!("missing ntdll.dll!NtQueryObject");
    };
    // SAFETY: Alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
    unsafe {
        let nt_query_object: extern "win64" fn(u64, u32, *mut u8, u32, *mut u32) -> u32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va.as_u64()).unwrap_or(0),
            ));
        let fd_ro = crate::platform::syscall::sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            b"/dev/null\0",
            crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
            0,
        );
        let Ok(fd_ro) = fd_ro else {
            panic!("gagal membuka /dev/null read-only");
        };
        let h_ro = lock.lock().handles.insert(
            windows_runtime::core::handle_table::HandleEntry::File(
                windows_runtime::FileDescriptorRaw(fd_ro.as_raw()),
            ),
        );
        let Some(h_ro) = h_ro else {
            panic!("gagal memasukkan handle read-only");
        };

        let mut buf = [0u8; 56];
        let mut ret_len = 0u32;
        // Buffer terlalu kecil -> STATUS_INFO_LENGTH_MISMATCH (0xC000_0004).
        assert_eq!(nt_query_object(h_ro.0, 0, buf.as_mut_ptr(), 16, &mut ret_len), 0xC000_0004);
        assert_eq!(ret_len, 56);
        // Invalid handle -> STATUS_INVALID_HANDLE (0xC000_0008).
        assert_eq!(nt_query_object(0, 0, buf.as_mut_ptr(), 56, &mut ret_len), 0xC000_0008);
        // Read-only file must have zero write/delete/dac bits (0x000D_0116).
        assert_eq!(nt_query_object(h_ro.0, 0, buf.as_mut_ptr(), 56, &mut ret_len), 0);
        assert_eq!(ret_len, 56);
        let granted_ro = u32::from_le_bytes(buf[4..8].try_into().unwrap_or([0; 4]));
        assert_eq!(granted_ro & 0x000D_0116, 0);
        assert_ne!(granted_ro, 0);

        let fd_rw = crate::platform::syscall::sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            b"/dev/null\0",
            crate::platform::syscall::O_RDWR | crate::platform::syscall::O_CLOEXEC,
            0,
        );
        let Ok(fd_rw) = fd_rw else {
            panic!("gagal membuka /dev/null read-write");
        };
        let Some(h_rw) = lock.lock().handles.insert(
            windows_runtime::core::handle_table::HandleEntry::File(
                windows_runtime::FileDescriptorRaw(fd_rw.as_raw()),
            ),
        ) else {
            panic!("gagal memasukkan handle read-write");
        };
        assert_eq!(nt_query_object(h_rw.0, 0, buf.as_mut_ptr(), 56, &mut ret_len), 0);
        let granted_rw = u32::from_le_bytes(buf[4..8].try_into().unwrap_or([0; 4]));
        assert_ne!(granted_rw & 0x000D_0116, 0);

        let _ = crate::win32::kernel32::win64_close_handle(h_ro.0);
        let _ = crate::win32::kernel32::win64_close_handle(h_rw.0);
    }
}
