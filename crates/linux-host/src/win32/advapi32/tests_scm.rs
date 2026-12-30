// Copyright (c) budicuy by dolphin developer 2026
//! Unit test SCM (`OpenSCManager`/`CreateService`/`ControlService`) dan `DeviceIoControl`.

use windows_runtime::sync::service_table::{
    SERVICE_KERNEL_DRIVER, ServiceStatusLayout, ServiceStatusProcessLayout,
};
use super::scm::*;

use windows_runtime::core::nt_types::Handle;
use windows_runtime::sync::service_table::{SERVICE_CONTROL_STOP, SERVICE_RUNNING_VALUE};

use crate::runtime::sync_primitives::FutexLock;
use crate::win32::kernel32::tests::make_test_state_for_sibling;
use crate::win32::kernel32::{
    ActiveRuntimeGuard, win64_close_handle, win64_create_file_w, win64_device_io_control,
    win64_get_last_error,
};

#[test]
fn scm_device_api_full_lifecycle_registers_virtual_device_and_handles_devio() {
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

    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = make_test_state_for_sibling();
    let lock = FutexLock::new(state);
    let _guard = ActiveRuntimeGuard::install(&lock);

    let scm = advapi32_open_sc_manager_w(core::ptr::null(), core::ptr::null(), 0);
    assert_ne!(scm, 0);
    let name_w = encode_utf16_nul("Wave4BTestDrv");
    let bin_w = encode_utf16_nul(r"C:\test.sys");
    let svc = advapi32_create_service_w(
        scm,
        name_w.as_ptr(),
        name_w.as_ptr(),
        0,
        SERVICE_KERNEL_DRIVER,
        3,
        0,
        bin_w.as_ptr(),
        core::ptr::null(),
        core::ptr::null_mut(),
        core::ptr::null(),
        core::ptr::null(),
        core::ptr::null(),
    );
    assert_ne!(svc, 0);
    assert_eq!(advapi32_start_service_w(svc, 0, core::ptr::null()), 1);

    let mut needed = 0u32;
    assert_eq!(
        advapi32_query_service_status_ex(svc, 0, core::ptr::null_mut(), 0, &mut needed),
        0
    );
    assert_eq!(needed, 36);
    assert_eq!(win64_get_last_error(), ERROR_INSUFFICIENT_BUFFER);

    let mut st = ServiceStatusProcessLayout::default();
    assert_eq!(
        advapi32_query_service_status_ex(
            svc,
            0,
            core::ptr::from_mut(&mut st).cast::<u8>(),
            36,
            &mut needed,
        ),
        1
    );
    assert_eq!(st.current_state, SERVICE_RUNNING_VALUE);

    let mut enum_buf = [0u8; 512];
    let mut returned = 0u32;
    let mut resume = 0u32;
    assert_eq!(
        advapi32_enum_services_status_ex_w(
            scm,
            0,
            SERVICE_KERNEL_DRIVER,
            3,
            enum_buf.as_mut_ptr(),
            512,
            &mut needed,
            &mut returned,
            &mut resume,
            core::ptr::null(),
        ),
        1
    );
    assert_eq!(returned, 1);

    // Buffer ukuran ganjil (511 byte) wajib tetap menghasilkan LPWSTR 2-byte aligned.
    let mut odd_buf = [0u8; 512];
    assert_eq!(
        advapi32_enum_services_status_ex_w(
            scm,
            0,
            SERVICE_KERNEL_DRIVER,
            3,
            odd_buf.as_mut_ptr(),
            511,
            &mut needed,
            &mut returned,
            &mut resume,
            core::ptr::null(),
        ),
        1
    );
    assert_eq!(returned, 1);
    // SAFETY: `odd_buf` berisi satu `EnumServiceStatusProcessWLayout` valid dari panggilan di atas.
    let entry = unsafe {
        core::ptr::read_unaligned(odd_buf.as_ptr().cast::<EnumServiceStatusProcessWLayout>())
    };
    assert_eq!(entry.service_name % 2, 0, "service_name LPWSTR must be 2-byte aligned");
    assert_eq!(entry.display_name % 2, 0, "display_name LPWSTR must be 2-byte aligned");

    // Buka perangkat virtual `\\.\Wave4BTestDrv` lalu kirim DeviceIoControl.
    let dev_path = encode_utf16_nul(r"\\.\Wave4BTestDrv");
    let h_dev = win64_create_file_w(dev_path.as_ptr(), 0, 0, core::ptr::null_mut(), 3, 0, 0);
    assert_ne!(h_dev, Handle::INVALID_HANDLE_VALUE.0);
    let mut bytes_ret = 99u32;
    assert_eq!(
        win64_device_io_control(
            h_dev,
            0x0022_2000,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
            &mut bytes_ret,
            core::ptr::null_mut(),
        ),
        0
    );
    assert_eq!(bytes_ret, 0);
    assert_eq!(win64_get_last_error(), ERROR_INVALID_FUNCTION);
    assert_eq!(win64_close_handle(h_dev), 1);

    // Perangkat tak terdaftar tidak boleh jatuh ke filesystem host.
    let unknown_path = encode_utf16_nul(r"\\.\NotRegistered");
    assert_eq!(
        win64_create_file_w(unknown_path.as_ptr(), 0, 0, core::ptr::null_mut(), 3, 0, 0),
        Handle::INVALID_HANDLE_VALUE.0
    );
    assert_eq!(win64_get_last_error(), 2); // ERROR_FILE_NOT_FOUND

    let mut stop_st = ServiceStatusLayout::default();
    assert_eq!(
        advapi32_control_service(
            svc,
            SERVICE_CONTROL_STOP,
            core::ptr::from_mut(&mut stop_st).cast::<u8>(),
        ),
        1
    );
    assert_eq!(advapi32_delete_service(svc), 1);
    assert_eq!(advapi32_close_service_handle(svc), 1);
    assert_eq!(advapi32_close_service_handle(scm), 1);
    assert_eq!(advapi32_close_service_handle(scm), 0);

    thread_ctx.clear_host_context_ptr();
    thread_ctx.reset_gs();
}
