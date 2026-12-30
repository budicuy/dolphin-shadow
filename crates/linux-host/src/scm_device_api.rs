// Copyright (c) budicuy by dolphin developer 2026
//! Handler Virtual SCM `advapi32.dll` (11 fungsi) dan routing perangkat virtual `DeviceNamespace`.

use core::fmt::Write as _;

use smallvec::SmallVec;
use windows_runtime::sync::device_namespace::DeviceId;
use windows_runtime::core::nt_types::Win32Error;
use windows_runtime::sync::service_table::{
    SERVICE_KERNEL_DRIVER, ServiceError, ServiceHandle, ServiceManagerHandle,
    ServiceStatusLayout, ServiceStatusProcessLayout,
};
use windows_runtime::core::unicode::utf8_to_utf16le;

use crate::platform::syscall::{FileDescriptor, sys_getpid, sys_write};
use crate::win64_api::{
    StackWriter, read_wide_c_str, set_last_error_code_inner, trace_named_call, with_runtime,
};

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_INVALID_FUNCTION: u32 = 1;

/// EnumServiceStatusProcessWLayout - Layout ABI `ENUM_SERVICE_STATUS_PROCESSW` Windows x64 (`56` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EnumServiceStatusProcessWLayout {
    service_name: u64,
    display_name: u64,
    service_status_process: ServiceStatusProcessLayout,
    padding0: u32,
}

const _: () = assert!(core::mem::size_of::<EnumServiceStatusProcessWLayout>() == 56);
const _: () = assert!(
    core::mem::offset_of!(EnumServiceStatusProcessWLayout, service_status_process) == 0x10
);

fn emit_scm_log(line: &StackWriter) {
    let _ = sys_write(FileDescriptor::STANDARD_ERROR, line.as_bytes());
}

fn read_opt_wide(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    read_wide_c_str(ptr)
}

fn utf8_or_empty(bytes: Option<&SmallVec<[u8; 256]>>) -> &str {
    bytes
        .and_then(|b| core::str::from_utf8(b).ok())
        .unwrap_or("")
}

fn encode_utf16_nul(text: &str) -> SmallVec<[u16; 128]> {
    let mut out = utf8_to_utf16le(text);
    out.push(0);
    out
}

/// emit_devio_log - Mencatat panggilan `DeviceIoControl` pada perangkat virtual ke `stderr`.
pub(crate) fn emit_devio_log(dev_name: &str, ioctl_code: u32, in_size: u32, out_size: u32) {
    let mut msg = StackWriter::new();
    let _ = writeln!(
        msg,
        "[DEVIO] dev=\"{dev_name}\" ioctl=0x{ioctl_code:08X} in={in_size} out={out_size}"
    );
    emit_scm_log(&msg);
}

/// handle_virtual_device_ioctl - Menangani `DeviceIoControl` pada `HandleEntry::VirtualDevice`.
///
/// # Parameters
/// - `dev_id`: Identifikator perangkat virtual terdaftar.
/// - `ioctl_code`: Kode `dwIoControlCode`.
/// - `in_size`: Ukuran buffer input dalam byte.
/// - `out_size`: Ukuran buffer output dalam byte.
/// - `bytes_returned`: Pointer output jumlah byte ditulis (opsional).
///
/// # Returns
/// Nilai `BOOL` Win32 (`0` untuk respons terkontrol `ERROR_INVALID_FUNCTION` di mode `Safe`).
pub(crate) fn handle_virtual_device_ioctl(
    dev_id: DeviceId,
    ioctl_code: u32,
    in_size: u32,
    out_size: u32,
    bytes_returned: *mut u32,
) -> i32 {
    if !bytes_returned.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `bytes_returned` writable bila non-null.
        unsafe { bytes_returned.write(0) };
    }
    let dev_name = with_runtime(|state| {
        state
            .device_namespace
            .get(dev_id)
            .map(|view| {
                let mut buf = SmallVec::<[u8; 64]>::new();
                buf.extend_from_slice(view.name.as_bytes());
                buf
            })
    })
    .flatten();
    let name_str = dev_name
        .as_ref()
        .and_then(|b| core::str::from_utf8(b).ok())
        .unwrap_or("unknown");
    emit_devio_log(name_str, ioctl_code, in_size, out_size);
    set_last_error_code_inner(ERROR_INVALID_FUNCTION);
    trace_named_call("kernel32.dll", "DeviceIoControl", 0);
    0
}

/// advapi32_open_sc_manager_w - Membuka handle `SC_HANDLE` Virtual SCM.
pub(crate) extern "win64" fn advapi32_open_sc_manager_w(
    _machine_name: *const u16,
    _database_name: *const u16,
    _desired_access: u32,
) -> u64 {
    let result = with_runtime(|state| state.service_table.open_sc_manager());
    let raw = match result {
        Some(Ok(h)) => {
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            let mut msg = StackWriter::new();
            let _ = writeln!(msg, "[SCM] OpenSCManagerW() -> 0x{:X}", h.0);
            emit_scm_log(&msg);
            h.0
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "OpenSCManagerW", raw);
    raw
}

/// advapi32_create_service_w - Mendaftarkan service baru ke `ServiceTable`.
pub(crate) extern "win64" fn advapi32_create_service_w(
    scm: u64,
    service_name: *const u16,
    display_name: *const u16,
    _desired_access: u32,
    service_type: u32,
    start_type: u32,
    _error_control: u32,
    binary_path_name: *const u16,
    _load_order_group: *const u16,
    _tag_id: *mut u32,
    _dependencies: *const u16,
    _service_start_name: *const u16,
    _password: *const u16,
) -> u64 {
    let name_bytes = read_opt_wide(service_name);
    let disp_bytes = read_opt_wide(display_name);
    let bin_bytes = read_opt_wide(binary_path_name);
    let name = utf8_or_empty(name_bytes.as_ref());
    let display = utf8_or_empty(disp_bytes.as_ref());
    let bin_path = utf8_or_empty(bin_bytes.as_ref());

    let result = with_runtime(|state| {
        state.service_table.create_service(
            ServiceManagerHandle(scm),
            name,
            display,
            service_type,
            start_type,
            bin_path,
        )
    });
    let raw = match result {
        Some(Ok(h)) => {
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            let mut msg = StackWriter::new();
            let _ = writeln!(
                msg,
                "[SCM] CreateServiceW(\"{name}\", type=0x{service_type:X}, bin=\"{bin_path}\") -> 0x{:X}",
                h.0
            );
            emit_scm_log(&msg);
            h.0
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "CreateServiceW", raw);
    raw
}

/// advapi32_open_service_w - Membuka handle service terdaftar (ASCII case-insensitive).
pub(crate) extern "win64" fn advapi32_open_service_w(
    scm: u64,
    service_name: *const u16,
    _desired_access: u32,
) -> u64 {
    let name_bytes = read_opt_wide(service_name);
    let name = utf8_or_empty(name_bytes.as_ref());
    let result = with_runtime(|state| {
        state
            .service_table
            .open_service(ServiceManagerHandle(scm), name)
    });
    let raw = match result {
        Some(Ok(h)) => {
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            let mut msg = StackWriter::new();
            let _ = writeln!(msg, "[SCM] OpenServiceW(\"{name}\") -> 0x{:X}", h.0);
            emit_scm_log(&msg);
            h.0
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "OpenServiceW", raw);
    raw
}

/// advapi32_start_service_w - Menjalankan service; untuk `SERVICE_KERNEL_DRIVER`, mendaftarkan perangkat virtual.
pub(crate) extern "win64" fn advapi32_start_service_w(
    service: u64,
    _num_args: u32,
    _arg_vectors: *const *const u16,
) -> i32 {
    let result = with_runtime(|state| {
        let mode = state.driver_mode;
        let view = state.service_table.start_service(ServiceHandle(service))?;
        let mut svc_name = SmallVec::<[u8; 64]>::new();
        svc_name.extend_from_slice(view.name.as_bytes());
        let is_driver = (view.service_type & SERVICE_KERNEL_DRIVER) != 0;
        if is_driver && let Ok(name_str) = core::str::from_utf8(&svc_name) {
            let _ = state.device_namespace.register(name_str, Some(name_str));
        }
        Ok::<_, ServiceError>((svc_name, is_driver, mode))
    });
    let ok = match result {
        Some(Ok((svc_name, is_driver, mode))) => {
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            let name_str = core::str::from_utf8(&svc_name).unwrap_or("");
            let mut msg = StackWriter::new();
            let _ = writeln!(
                msg,
                "[SCM] StartServiceW(\"{name_str}\", driver={is_driver}, mode={mode:?}) -> RUNNING"
            );
            emit_scm_log(&msg);
            1
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "StartServiceW", u64::try_from(ok).unwrap_or(0));
    ok
}

/// advapi32_control_service - Mengirim kontrol (`STOP` / `INTERROGATE`) ke service.
pub(crate) extern "win64" fn advapi32_control_service(
    service: u64,
    control: u32,
    status_out: *mut u8,
) -> i32 {
    if status_out.is_null() {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("advapi32.dll", "ControlService", 0);
        return 0;
    }
    let result = with_runtime(|state| {
        let svc_h = ServiceHandle(service);
        let status = state.service_table.control_service(svc_h, control)?;
        if control == windows_runtime::sync::service_table::SERVICE_CONTROL_STOP
            && let Ok(view) = state.service_table.query_service_record(svc_h)
        {
            let mut svc_name = SmallVec::<[u8; 64]>::new();
            svc_name.extend_from_slice(view.name.as_bytes());
            if let Ok(name_str) = core::str::from_utf8(&svc_name) {
                state.device_namespace.unregister_by_service(name_str);
            }
        }
        Ok::<ServiceStatusLayout, ServiceError>(status)
    });
    let ok = match result {
        Some(Ok(status)) => {
            // SAFETY: `status_out` non-null dan kontrak `ControlService` mewajibkan 28 byte writable.
            unsafe { core::ptr::write_unaligned(status_out.cast::<ServiceStatusLayout>(), status) };
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            1
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "ControlService", u64::try_from(ok).unwrap_or(0));
    ok
}

/// advapi32_delete_service - Menandai service untuk dihapus dan melepas perangkat virtualnya.
pub(crate) extern "win64" fn advapi32_delete_service(service: u64) -> i32 {
    let result = with_runtime(|state| {
        let svc_h = ServiceHandle(service);
        let mut svc_name = SmallVec::<[u8; 64]>::new();
        if let Ok(view) = state.service_table.query_service_record(svc_h) {
            svc_name.extend_from_slice(view.name.as_bytes());
        }
        state.service_table.delete_service(svc_h)?;
        if let Ok(name_str) = core::str::from_utf8(&svc_name) {
            state.device_namespace.unregister_by_service(name_str);
        }
        Ok::<_, ServiceError>(svc_name)
    });
    let ok = match result {
        Some(Ok(svc_name)) => {
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            let name_str = core::str::from_utf8(&svc_name).unwrap_or("");
            let mut msg = StackWriter::new();
            let _ = writeln!(msg, "[SCM] DeleteService(\"{name_str}\") -> OK");
            emit_scm_log(&msg);
            1
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "DeleteService", u64::try_from(ok).unwrap_or(0));
    ok
}

/// advapi32_change_service_config_w - Memperbarui tipe, start type, atau binary path service.
pub(crate) extern "win64" fn advapi32_change_service_config_w(
    service: u64,
    service_type: u32,
    start_type: u32,
    _error_control: u32,
    binary_path_name: *const u16,
    _load_order_group: *const u16,
    _tag_id: *mut u32,
    _dependencies: *const u16,
    _service_start_name: *const u16,
    _password: *const u16,
    _display_name: *const u16,
) -> i32 {
    let bin_bytes = read_opt_wide(binary_path_name);
    let bin_opt = bin_bytes
        .as_ref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let result = with_runtime(|state| {
        state
            .service_table
            .change_service_config(ServiceHandle(service), service_type, start_type, bin_opt)
    });
    let ok = match result {
        Some(Ok(())) => {
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            1
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "ChangeServiceConfigW", u64::try_from(ok).unwrap_or(0));
    ok
}

/// advapi32_query_service_status - Menulis `SERVICE_STATUS` (28 byte) untuk handle service.
pub(crate) extern "win64" fn advapi32_query_service_status(
    service: u64,
    status_out: *mut u8,
) -> i32 {
    if status_out.is_null() {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("advapi32.dll", "QueryServiceStatus", 0);
        return 0;
    }
    let result = with_runtime(|state| state.service_table.query_service_status(ServiceHandle(service)));
    let ok = match result {
        Some(Ok(status)) => {
            // SAFETY: `status_out` non-null dan kontrak mewajibkan 28 byte writable.
            unsafe { core::ptr::write_unaligned(status_out.cast::<ServiceStatusLayout>(), status) };
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            1
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "QueryServiceStatus", u64::try_from(ok).unwrap_or(0));
    ok
}

/// advapi32_query_service_status_ex - Menulis `SERVICE_STATUS_PROCESS` (36 byte) dan `pcbBytesNeeded`.
pub(crate) extern "win64" fn advapi32_query_service_status_ex(
    service: u64,
    info_level: u32,
    buffer: *mut u8,
    buf_size: u32,
    bytes_needed: *mut u32,
) -> i32 {
    const NEEDED: u32 = 36;
    if info_level != 0 {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("advapi32.dll", "QueryServiceStatusEx", 0);
        return 0;
    }
    if !bytes_needed.is_null() {
        // SAFETY: `bytes_needed` writable 4 byte bila non-null.
        unsafe { bytes_needed.write(NEEDED) };
    }
    if buf_size < NEEDED || buffer.is_null() {
        set_last_error_code_inner(ERROR_INSUFFICIENT_BUFFER);
        trace_named_call("advapi32.dll", "QueryServiceStatusEx", 0);
        return 0;
    }
    let pid = sys_getpid();
    let result = with_runtime(|state| {
        state
            .service_table
            .query_service_status_process(ServiceHandle(service), pid)
    });
    let ok = match result {
        Some(Ok(status)) => {
            // SAFETY: `buffer` non-null dan `buf_size >= 36`.
            unsafe {
                core::ptr::write_unaligned(buffer.cast::<ServiceStatusProcessLayout>(), status)
            };
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            1
        }
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            0
        }
        None => 0,
    };
    trace_named_call("advapi32.dll", "QueryServiceStatusEx", u64::try_from(ok).unwrap_or(0));
    ok
}

/// advapi32_enum_services_status_ex_w - Mengenumerasi seluruh entri `ENUM_SERVICE_STATUS_PROCESSW`.
pub(crate) extern "win64" fn advapi32_enum_services_status_ex_w(
    scm: u64,
    info_level: u32,
    _service_type: u32,
    _service_state: u32,
    services_buf: *mut u8,
    buf_size: u32,
    bytes_needed: *mut u32,
    services_returned: *mut u32,
    resume_handle: *mut u32,
    _group_name: *const u16,
) -> i32 {
    if info_level != 0 {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("advapi32.dll", "EnumServicesStatusExW", 0);
        return 0;
    }
    if !services_returned.is_null() {
        // SAFETY: `services_returned` writable 4 byte bila non-null.
        unsafe { services_returned.write(0) };
    }
    let pid = sys_getpid();
    let snapshot = with_runtime(|state| {
        let list = state
            .service_table
            .enum_services(ServiceManagerHandle(scm), pid)?;
        let mut owned = SmallVec::<[(SmallVec<[u16; 128]>, SmallVec<[u16; 128]>, ServiceStatusProcessLayout); 8]>::new();
        let mut needed: usize = 0;
        for (name, disp, status) in list {
            let nw = encode_utf16_nul(name);
            let dw = encode_utf16_nul(disp);
            needed = needed
                .checked_add(core::mem::size_of::<EnumServiceStatusProcessWLayout>())
                .and_then(|v| v.checked_add(nw.len().saturating_mul(2)))
                .and_then(|v| v.checked_add(dw.len().saturating_mul(2)))
                .unwrap_or(usize::MAX);
            owned.push((nw, dw, status));
        }
        Ok::<_, ServiceError>((owned, needed))
    });
    let (owned, needed_usize) = match snapshot {
        Some(Ok(pair)) => pair,
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            trace_named_call("advapi32.dll", "EnumServicesStatusExW", 0);
            return 0;
        }
        None => return 0,
    };
    let needed_u32 = u32::try_from(needed_usize).unwrap_or(u32::MAX);
    let cap_usize = usize::try_from(buf_size).unwrap_or(0);
    if services_buf.is_null() || cap_usize < needed_usize {
        if !bytes_needed.is_null() {
            // SAFETY: `bytes_needed` writable 4 byte bila non-null.
            unsafe { bytes_needed.write(needed_u32) };
        }
        set_last_error_code_inner(ERROR_MORE_DATA);
        trace_named_call("advapi32.dll", "EnumServicesStatusExW", 0);
        return 0;
    }

    // Tulis string UTF-16LE secara maju tepat setelah array struct (kelipatan 8 byte),
    // sehingga pointer LPWSTR selalu selaras 2 byte bahkan saat `buf_size` ganjil.
    let entry_size = core::mem::size_of::<EnumServiceStatusProcessWLayout>();
    let mut str_cursor = owned.len().saturating_mul(entry_size);
    for (idx, (nw, dw, status)) in owned.iter().enumerate() {
        let name_bytes = nw.len().saturating_mul(2);
        let disp_bytes = dw.len().saturating_mul(2);
        // SAFETY: `str_cursor + name_bytes <= needed_usize <= cap_usize`.
        let name_dst = unsafe { services_buf.add(str_cursor) };
        // SAFETY: Rentang tujuan valid dan tidak tumpang tindih dengan `nw`.
        unsafe { core::ptr::copy_nonoverlapping(nw.as_ptr().cast::<u8>(), name_dst, name_bytes) };
        str_cursor = str_cursor.saturating_add(name_bytes);
        // SAFETY: `str_cursor + disp_bytes <= needed_usize <= cap_usize`.
        let disp_dst = unsafe { services_buf.add(str_cursor) };
        // SAFETY: Rentang tujuan valid dan tidak tumpang tindih dengan `dw`.
        unsafe { core::ptr::copy_nonoverlapping(dw.as_ptr().cast::<u8>(), disp_dst, disp_bytes) };
        str_cursor = str_cursor.saturating_add(disp_bytes);

        let rec = EnumServiceStatusProcessWLayout {
            service_name: u64::try_from(name_dst.addr()).unwrap_or(0),
            display_name: u64::try_from(disp_dst.addr()).unwrap_or(0),
            service_status_process: *status,
            padding0: 0,
        };
        // SAFETY: `(idx + 1) * entry_size <= owned.len() * entry_size`.
        unsafe {
            core::ptr::write_unaligned(
                services_buf.add(idx * entry_size).cast::<EnumServiceStatusProcessWLayout>(),
                rec,
            );
        }
    }
    if !bytes_needed.is_null() {
        // SAFETY: `bytes_needed` writable 4 byte bila non-null.
        unsafe { bytes_needed.write(0) };
    }
    if !services_returned.is_null() {
        let count = u32::try_from(owned.len()).unwrap_or(0);
        // SAFETY: `services_returned` writable 4 byte bila non-null.
        unsafe { services_returned.write(count) };
    }
    if !resume_handle.is_null() {
        // SAFETY: `resume_handle` writable 4 byte bila non-null.
        unsafe { resume_handle.write(0) };
    }
    set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
    trace_named_call("advapi32.dll", "EnumServicesStatusExW", 1);
    1
}

/// advapi32_close_service_handle - Menutup handle Virtual SCM atau service.
pub(crate) extern "win64" fn advapi32_close_service_handle(handle: u64) -> i32 {
    let closed = with_runtime(|state| state.service_table.close_handle(handle)).unwrap_or(false);
    let ok = i32::from(closed);
    if closed {
        set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
    } else {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_HANDLE.0);
    }
    trace_named_call("advapi32.dll", "CloseServiceHandle", u64::try_from(ok).unwrap_or(0));
    ok
}

#[cfg(test)]
mod tests {
    use windows_runtime::core::nt_types::Handle;
    use windows_runtime::sync::service_table::{SERVICE_CONTROL_STOP, SERVICE_RUNNING_VALUE};

    use super::*;
    use crate::runtime::sync_primitives::FutexLock;
    use crate::win64_api::tests::make_test_state_for_sibling;
    use crate::win64_api::{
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

        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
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
}
