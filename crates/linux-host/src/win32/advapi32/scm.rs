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
use crate::win32::kernel32::{
    StackWriter, read_wide_c_str, set_last_error_code_inner, trace_named_call, with_runtime,
};

pub(super) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MORE_DATA: u32 = 234;
pub(super) const ERROR_INVALID_FUNCTION: u32 = 1;

/// EnumServiceStatusProcessWLayout - Layout ABI `ENUM_SERVICE_STATUS_PROCESSW` Windows x64 (`56` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct EnumServiceStatusProcessWLayout {
    pub(super) service_name: u64,
    pub(super) display_name: u64,
    pub(super) service_status_process: ServiceStatusProcessLayout,
    pub(super) padding0: u32,
}

const _: () = assert!(core::mem::size_of::<EnumServiceStatusProcessWLayout>() == 56);
const _: () = assert!(
    core::mem::offset_of!(EnumServiceStatusProcessWLayout, service_status_process) == 0x10
);

pub(super) fn emit_scm_log(line: &StackWriter) {
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, line.as_bytes());
    }
}

pub(super) fn read_opt_wide(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    read_wide_c_str(ptr)
}

pub(super) fn utf8_or_empty(bytes: Option<&SmallVec<[u8; 256]>>) -> &str {
    bytes
        .and_then(|b| core::str::from_utf8(b).ok())
        .unwrap_or("")
}

pub(super) fn encode_utf16_nul(text: &str) -> SmallVec<[u16; 128]> {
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
    device_handle: u64,
    ioctl_code: u32,
    in_buffer: *const u8,
    in_size: u32,
    out_buffer: *mut u8,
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

    let in_len = if in_buffer.is_null() {
        0
    } else {
        usize::try_from(in_size).unwrap_or(0)
    };
    let out_len = if out_buffer.is_null() {
        0
    } else {
        usize::try_from(out_size).unwrap_or(0)
    };
    let in_slice = if in_len > 0 {
        // SAFETY: Pemanggil Win64 menjamin `in_buffer` readable sepanjang `in_size`.
        unsafe { core::slice::from_raw_parts(in_buffer, in_len) }
    } else {
        &[]
    };
    let out_slice = if out_len > 0 {
        // SAFETY: Pemanggil Win64 menjamin `out_buffer` writable sepanjang `out_size`.
        unsafe { core::slice::from_raw_parts_mut(out_buffer, out_len) }
    } else {
        &mut []
    };
    let file_key = (u64::from(sys_getpid()) << 32) | (device_handle & 0xFFFF_FFFF);
    static DUMPED_RING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if ioctl_code == 0x0022_1C24 && !DUMPED_RING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        let _ = crate::win32::kernel32::with_current_thread(|ctx| ctx.dump_call_ring_to_stderr());
    }
    if let Some((ntstatus, info)) = crate::ipc::driver_ipc::send_driver_irp(
        name_str,
        crate::ipc::driver_ipc::IRP_MJ_DEVICE_CONTROL,
        ioctl_code,
        file_key,
        in_slice,
        out_slice,
    ) {
        if !bytes_returned.is_null() {
            let written = u32::try_from(info).unwrap_or(0);
            // SAFETY: `bytes_returned` non-null writable 4 byte.
            unsafe { bytes_returned.write(written) };
        }
        let ok = if (ntstatus as i32) >= 0 {
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            1
        } else {
            let dos_err = crate::win32::ntdll::ntdll_rtl_nt_status_to_dos_error(ntstatus);
            set_last_error_code_inner(dos_err);
            0
        };
        let mut msg = StackWriter::new();
        let _ = writeln!(
            msg,
            "[DEVIO-DRV] dev=\"{name_str}\" ioctl=0x{ioctl_code:08X} in={in_size} out={out_size} -> st=0x{ntstatus:08X} info={info} ok={ok}"
        );
        emit_scm_log(&msg);
        trace_named_call("kernel32.dll", "DeviceIoControl", u64::try_from(ok).unwrap_or(0));
        return ok;
    }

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
/// Untuk service Win32 user-mode non-driver dengan `binary_path`, meluncurkan executable service sebagai proses anak.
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
        let mut bin_buf = SmallVec::<[u8; 256]>::new();
        bin_buf.extend_from_slice(view.binary_path.as_bytes());
        let is_driver = (view.service_type & SERVICE_KERNEL_DRIVER) != 0;
        let mut spawned_pid: Option<u32> = None;
        let mut spawn_err: Option<&'static str> = None;
        if is_driver {
            if let Ok(name_str) = core::str::from_utf8(&svc_name) {
                let bin_str = core::str::from_utf8(&bin_buf).unwrap_or("").trim();
                let mut norm_bin = SmallVec::<[u8; 256]>::new();
                let cleaned = bin_str
                    .trim_matches('"')
                    .strip_prefix(r"\??\")
                    .unwrap_or_else(|| bin_str.trim_matches('"'));
                if let Some(rest) = cleaned
                    .strip_prefix(r"\SystemRoot\")
                    .or_else(|| cleaned.strip_prefix(r"\systemroot\"))
                {
                    norm_bin.extend_from_slice(br"C:\Windows\");
                    norm_bin.extend_from_slice(rest.as_bytes());
                } else if cleaned.to_ascii_lowercase().starts_with(r"system32\") {
                    norm_bin.extend_from_slice(br"C:\Windows\");
                    norm_bin.extend_from_slice(cleaned.as_bytes());
                } else {
                    norm_bin.extend_from_slice(cleaned.as_bytes());
                }
                let norm_str = core::str::from_utf8(&norm_bin).unwrap_or("");
                if crate::ipc::driver_ipc::has_live_driver_socket(name_str) {
                    let _ = state.device_namespace.register(name_str, Some(name_str));
                } else if !norm_str.is_empty()
                    && norm_str.to_ascii_lowercase().ends_with(".sys")
                    && let Ok(host_sys) =
                        state.module_loader.filesystem().resolve_existing_path(norm_str)
                {
                    let host_sys_trimmed = host_sys.strip_suffix(&[0]).unwrap_or(&host_sys);
                    crate::ipc::driver_ipc::clear_driver_ready(name_str);
                    let req = crate::runtime::process_manager::ProcessSpawnRequest {
                        executable_host_path: host_sys_trimmed,
                        command_line_utf8: name_str,
                        current_dir_host_path: None,
                        ntsync_device_fd: Some(state.ntsync.device_fd()),
                        inherited_handles: &[],
                    };
                    match state.process_manager.spawn_child_with_refs(&mut state.ntsync, &req, 1) {
                        Ok((_proc_id, pid)) => spawned_pid = Some(pid),
                        Err(_) => spawn_err = Some("driver_spawn_failed"),
                    }
                    let _ = state.device_namespace.register(name_str, Some(name_str));
                    if spawned_pid.is_none() {
                        crate::ipc::shared_sync::publish_shared_device(name_str);
                    }
                } else {
                    let _ = state.device_namespace.register(name_str, Some(name_str));
                    crate::ipc::shared_sync::publish_shared_device(name_str);
                }
            }
        } else if let Ok(bin_str) = core::str::from_utf8(&bin_buf) {
            let trimmed = bin_str.trim();
            if !trimmed.is_empty() {
                let first_token = if let Some(rest) = trimmed.strip_prefix('"') {
                    rest.split('"').next().unwrap_or(rest)
                } else {
                    trimmed.split_whitespace().next().unwrap_or(trimmed)
                };
                match state.module_loader.filesystem().resolve_existing_path(first_token) {
                    Ok(host_exe) => {
                        let host_exe_trimmed = host_exe.strip_suffix(&[0]).unwrap_or(&host_exe);
                        let req = crate::runtime::process_manager::ProcessSpawnRequest {
                            executable_host_path: host_exe_trimmed,
                            command_line_utf8: trimmed,
                            current_dir_host_path: None,
                            ntsync_device_fd: Some(state.ntsync.device_fd()),
                            inherited_handles: &[],
                        };
                        match state.process_manager.spawn_child_with_refs(&mut state.ntsync, &req, 1) {
                            Ok((_proc_id, pid)) => spawned_pid = Some(pid),
                            Err(_) => spawn_err = Some("spawn_failed"),
                        }
                    }
                    Err(_) => spawn_err = Some("exe_not_found"),
                }
            }
        }
        Ok::<_, ServiceError>((svc_name, is_driver, mode, bin_buf, spawned_pid, spawn_err))
    });
    let ok = match result {
        Some(Ok((svc_name, is_driver, mode, bin_buf, spawned_pid, spawn_err))) => {
            let name_str = core::str::from_utf8(&svc_name).unwrap_or("");
            let drv_ready = if is_driver && let Some(dpid) = spawned_pid {
                Some(crate::ipc::driver_ipc::wait_for_driver_ready(name_str, dpid, 5000))
            } else {
                None
            };
            set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
            let bin_str = core::str::from_utf8(&bin_buf).unwrap_or("");
            let mut msg = StackWriter::new();
            let _ = writeln!(
                msg,
                "[SCM] StartServiceW(\"{name_str}\", driver={is_driver}, mode={mode:?}, bin=\"{bin_str}\", pid={spawned_pid:?}, ready={drv_ready:?}, err={spawn_err:?}) -> RUNNING"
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
    if needed_usize > 0 && (services_buf.is_null() || cap_usize < needed_usize) {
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

/// advapi32_enum_services_status_ex_a - Varian ANSI dari `EnumServicesStatusExW`.
pub(crate) extern "win64" fn advapi32_enum_services_status_ex_a(
    scm: u64,
    info_level: u32,
    _service_type: u32,
    _service_state: u32,
    services_buf: *mut u8,
    buf_size: u32,
    bytes_needed: *mut u32,
    services_returned: *mut u32,
    resume_handle: *mut u32,
    _group_name: *const u8,
) -> i32 {
    if info_level != 0 {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("advapi32.dll", "EnumServicesStatusExA", 0);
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
        let mut owned =
            SmallVec::<[(SmallVec<[u8; 128]>, SmallVec<[u8; 128]>, ServiceStatusProcessLayout); 8]>::new();
        let mut needed: usize = 0;
        for (name, disp, status) in list {
            let mut na = SmallVec::<[u8; 128]>::from_slice(name.as_bytes());
            na.push(0);
            let mut da = SmallVec::<[u8; 128]>::from_slice(disp.as_bytes());
            da.push(0);
            needed = needed
                .checked_add(core::mem::size_of::<EnumServiceStatusProcessWLayout>())
                .and_then(|v| v.checked_add(na.len()))
                .and_then(|v| v.checked_add(da.len()))
                .unwrap_or(usize::MAX);
            owned.push((na, da, status));
        }
        Ok::<_, ServiceError>((owned, needed))
    });
    let (owned, needed_usize) = match snapshot {
        Some(Ok(pair)) => pair,
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            trace_named_call("advapi32.dll", "EnumServicesStatusExA", 0);
            return 0;
        }
        None => return 0,
    };
    let needed_u32 = u32::try_from(needed_usize).unwrap_or(u32::MAX);
    let cap_usize = usize::try_from(buf_size).unwrap_or(0);
    if needed_usize > 0 && (services_buf.is_null() || cap_usize < needed_usize) {
        if !bytes_needed.is_null() {
            // SAFETY: `bytes_needed` writable 4 byte bila non-null.
            unsafe { bytes_needed.write(needed_u32) };
        }
        set_last_error_code_inner(ERROR_MORE_DATA);
        trace_named_call("advapi32.dll", "EnumServicesStatusExA", 0);
        return 0;
    }
    let entry_size = core::mem::size_of::<EnumServiceStatusProcessWLayout>();
    let mut str_cursor = owned.len().saturating_mul(entry_size);
    for (idx, (na, da, status)) in owned.iter().enumerate() {
        // SAFETY: `str_cursor + na.len() <= needed_usize <= cap_usize`.
        let name_dst = unsafe { services_buf.add(str_cursor) };
        // SAFETY: Rentang tujuan valid dan tidak tumpang tindih dengan `na`.
        unsafe { core::ptr::copy_nonoverlapping(na.as_ptr(), name_dst, na.len()) };
        str_cursor = str_cursor.saturating_add(na.len());
        // SAFETY: `str_cursor + da.len() <= needed_usize <= cap_usize`.
        let disp_dst = unsafe { services_buf.add(str_cursor) };
        // SAFETY: Rentang tujuan valid dan tidak tumpang tindih dengan `da`.
        unsafe { core::ptr::copy_nonoverlapping(da.as_ptr(), disp_dst, da.len()) };
        str_cursor = str_cursor.saturating_add(da.len());

        let rec = EnumServiceStatusProcessWLayout {
            service_name: u64::try_from(name_dst.addr()).unwrap_or(0),
            display_name: u64::try_from(disp_dst.addr()).unwrap_or(0),
            service_status_process: *status,
            padding0: 0,
        };
        // SAFETY: `(idx + 1) * entry_size <= owned.len() * entry_size`.
        unsafe {
            core::ptr::write_unaligned(
                services_buf
                    .add(idx * entry_size)
                    .cast::<EnumServiceStatusProcessWLayout>(),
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
    trace_named_call("advapi32.dll", "EnumServicesStatusExA", 1);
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

pub(crate) use super::scm_ctrl::{
    advapi32_change_service_config2_w, advapi32_change_service_config_a, advapi32_create_service_a,
    advapi32_open_sc_manager_a, advapi32_open_service_a, advapi32_query_service_config_w,
    advapi32_register_service_ctrl_handler_a, advapi32_register_service_ctrl_handler_ex_a,
    advapi32_register_service_ctrl_handler_ex_w, advapi32_register_service_ctrl_handler_w,
    advapi32_set_service_status, advapi32_start_service_a,
    advapi32_start_service_ctrl_dispatcher_a, advapi32_start_service_ctrl_dispatcher_w,
};


