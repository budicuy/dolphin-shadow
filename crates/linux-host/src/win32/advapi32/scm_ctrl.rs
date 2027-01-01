// Copyright (c) budicuy by dolphin developer 2026
//! Wrapper ANSI SCM, `QueryServiceConfigW`, dan Service Control Dispatcher `advapi32.dll`.

use core::fmt::Write as _;

use smallvec::SmallVec;
use windows_runtime::core::nt_types::Win32Error;
use windows_runtime::sync::service_table::{
    ServiceError, ServiceHandle, ServiceStatusLayout, SERVICE_STOPPED_VALUE,
};

use super::scm::{
    ERROR_INSUFFICIENT_BUFFER, advapi32_change_service_config_w, advapi32_create_service_w,
    advapi32_open_sc_manager_w, advapi32_open_service_w, advapi32_start_service_w, emit_scm_log,
    encode_utf16_nul, read_opt_wide, utf8_or_empty,
};
use crate::win32::kernel32::{StackWriter, set_last_error_code_inner, trace_named_call, with_runtime};

fn read_opt_ansi_to_wide(ptr: *const u8) -> Option<SmallVec<[u16; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u16; 256]>::new();
    for idx in 0..255usize {
        // SAFETY: Pemanggil Win64 menjamin string ANSI null-terminated valid.
        let b = unsafe { ptr.add(idx).read_unaligned() };
        if b == 0 {
            break;
        }
        out.push(u16::from(b));
    }
    out.push(0);
    Some(out)
}

/// advapi32_open_sc_manager_a - Wrapper ANSI `OpenSCManagerA`.
pub(crate) extern "win64" fn advapi32_open_sc_manager_a(
    machine_name: *const u8,
    database_name: *const u8,
    desired_access: u32,
) -> u64 {
    let m = read_opt_ansi_to_wide(machine_name);
    let d = read_opt_ansi_to_wide(database_name);
    advapi32_open_sc_manager_w(
        m.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        d.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        desired_access,
    )
}

/// advapi32_create_service_a - Wrapper ANSI `CreateServiceA`.
pub(crate) extern "win64" fn advapi32_create_service_a(
    scm: u64,
    service_name: *const u8,
    display_name: *const u8,
    desired_access: u32,
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path_name: *const u8,
    _load_order_group: *const u8,
    tag_id: *mut u32,
    _dependencies: *const u8,
    _service_start_name: *const u8,
    _password: *const u8,
) -> u64 {
    let sn = read_opt_ansi_to_wide(service_name);
    let dn = read_opt_ansi_to_wide(display_name);
    let bp = read_opt_ansi_to_wide(binary_path_name);
    advapi32_create_service_w(
        scm,
        sn.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        dn.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        desired_access,
        service_type,
        start_type,
        error_control,
        bp.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        core::ptr::null(),
        tag_id,
        core::ptr::null(),
        core::ptr::null(),
        core::ptr::null(),
    )
}

/// advapi32_open_service_a - Wrapper ANSI `OpenServiceA`.
pub(crate) extern "win64" fn advapi32_open_service_a(
    scm: u64,
    service_name: *const u8,
    desired_access: u32,
) -> u64 {
    let sn = read_opt_ansi_to_wide(service_name);
    advapi32_open_service_w(
        scm,
        sn.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        desired_access,
    )
}

/// advapi32_start_service_a - Wrapper ANSI `StartServiceA`.
pub(crate) extern "win64" fn advapi32_start_service_a(
    service: u64,
    num_args: u32,
    _arg_vectors: *const *const u8,
) -> i32 {
    advapi32_start_service_w(service, num_args, core::ptr::null())
}

/// advapi32_change_service_config_a - Wrapper ANSI `ChangeServiceConfigA`.
pub(crate) extern "win64" fn advapi32_change_service_config_a(
    service: u64,
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path_name: *const u8,
    _load_order_group: *const u8,
    tag_id: *mut u32,
    _dependencies: *const u8,
    _service_start_name: *const u8,
    _password: *const u8,
    display_name: *const u8,
) -> i32 {
    let bp = read_opt_ansi_to_wide(binary_path_name);
    let dn = read_opt_ansi_to_wide(display_name);
    advapi32_change_service_config_w(
        service,
        service_type,
        start_type,
        error_control,
        bp.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        core::ptr::null(),
        tag_id,
        core::ptr::null(),
        core::ptr::null(),
        core::ptr::null(),
        dn.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
    )
}

/// QueryServiceConfigWLayout - Layout ABI `QUERY_SERVICE_CONFIGW` Win64 (`64` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct QueryServiceConfigWLayout {
    pub(super) service_type: u32,
    pub(super) start_type: u32,
    pub(super) error_control: u32,
    pub(super) padding0: u32,
    pub(super) binary_path_name: u64,
    pub(super) load_order_group: u64,
    pub(super) tag_id: u32,
    pub(super) padding1: u32,
    pub(super) dependencies: u64,
    pub(super) service_start_name: u64,
    pub(super) display_name: u64,
}

const _: () = assert!(core::mem::size_of::<QueryServiceConfigWLayout>() == 64);
const _: () = assert!(core::mem::offset_of!(QueryServiceConfigWLayout, binary_path_name) == 16);
const _: () = assert!(core::mem::offset_of!(QueryServiceConfigWLayout, display_name) == 56);

/// advapi32_query_service_config_w - Mengisi struktur `QUERY_SERVICE_CONFIGW` untuk handle service.
pub(crate) extern "win64" fn advapi32_query_service_config_w(
    service: u64,
    cfg_buf: *mut u8,
    buf_size: u32,
    bytes_needed: *mut u32,
) -> i32 {
    let snapshot = with_runtime(|state| {
        let view = state.service_table.query_service_record(ServiceHandle(service))?;
        let bin_w = encode_utf16_nul(view.binary_path);
        let disp_w = encode_utf16_nul(view.display_name);
        Ok::<_, ServiceError>((view.service_type, view.start_type, bin_w, disp_w))
    });
    let (service_type, start_type, bin_w, disp_w) = match snapshot {
        Some(Ok(data)) => data,
        Some(Err(err)) => {
            set_last_error_code_inner(err.to_win32().0);
            trace_named_call("advapi32.dll", "QueryServiceConfigW", 0);
            return 0;
        }
        None => return 0,
    };
    let header_sz = core::mem::size_of::<QueryServiceConfigWLayout>();
    let bin_bytes = bin_w.len().saturating_mul(2);
    let disp_bytes = disp_w.len().saturating_mul(2);
    let needed = header_sz.saturating_add(bin_bytes).saturating_add(disp_bytes);
    let needed_u32 = u32::try_from(needed).unwrap_or(u32::MAX);
    if !bytes_needed.is_null() {
        // SAFETY: `bytes_needed` non-null writable 4 byte.
        unsafe { bytes_needed.write(needed_u32) };
    }
    let cap = usize::try_from(buf_size).unwrap_or(0);
    if cfg_buf.is_null() || cap < needed {
        set_last_error_code_inner(ERROR_INSUFFICIENT_BUFFER);
        trace_named_call("advapi32.dll", "QueryServiceConfigW", 0);
        return 0;
    }
    // SAFETY: `needed <= cap` dan `cfg_buf` non-null writable.
    let bin_dst = unsafe { cfg_buf.add(header_sz) };
    // SAFETY: Rentang tujuan valid dan tidak tumpang tindih dengan `bin_w`.
    unsafe { core::ptr::copy_nonoverlapping(bin_w.as_ptr().cast::<u8>(), bin_dst, bin_bytes) };
    // SAFETY: `header_sz + bin_bytes + disp_bytes <= cap`.
    let disp_dst = unsafe { cfg_buf.add(header_sz + bin_bytes) };
    // SAFETY: Rentang tujuan valid dan tidak tumpang tindih dengan `disp_w`.
    unsafe { core::ptr::copy_nonoverlapping(disp_w.as_ptr().cast::<u8>(), disp_dst, disp_bytes) };
    let cfg = QueryServiceConfigWLayout {
        service_type,
        start_type,
        error_control: 1,
        padding0: 0,
        binary_path_name: u64::try_from(bin_dst.addr()).unwrap_or(0),
        load_order_group: 0,
        tag_id: 0,
        padding1: 0,
        dependencies: 0,
        service_start_name: 0,
        display_name: u64::try_from(disp_dst.addr()).unwrap_or(0),
    };
    // SAFETY: `cap >= header_sz` dan `cfg_buf` non-null writable.
    unsafe { core::ptr::write_unaligned(cfg_buf.cast::<QueryServiceConfigWLayout>(), cfg) };
    set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
    trace_named_call("advapi32.dll", "QueryServiceConfigW", 1);
    1
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct ServiceTableEntryWLayout {
    service_name: u64,
    service_proc: u64,
}

const _: () = assert!(core::mem::size_of::<ServiceTableEntryWLayout>() == 16);

static NEXT_SVC_STATUS_HANDLE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x5348_0000_0000_0001);
static SERVICE_DISPATCH_STOPPED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// advapi32_start_service_ctrl_dispatcher_w - Memanggil `lpServiceProc(1, [lpServiceName])` dan menunggu `SERVICE_STOPPED`.
pub(crate) extern "win64" fn advapi32_start_service_ctrl_dispatcher_w(table: *const u8) -> i32 {
    if table.is_null() {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("advapi32.dll", "StartServiceCtrlDispatcherW", 0);
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin `table` menunjuk array `SERVICE_TABLE_ENTRYW` null-terminated.
    let entry = unsafe { core::ptr::read_unaligned(table.cast::<ServiceTableEntryWLayout>()) };
    if entry.service_proc == 0 {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("advapi32.dll", "StartServiceCtrlDispatcherW", 0);
        return 0;
    }
    let name_bytes = read_opt_wide(core::ptr::with_exposed_provenance(
        usize::try_from(entry.service_name).unwrap_or(0),
    ));
    let name = utf8_or_empty(name_bytes.as_ref());
    let mut msg = StackWriter::new();
    let _ = writeln!(
        msg,
        "[SCM-SVC] StartServiceCtrlDispatcherW(\"{name}\", proc=0x{:X})",
        entry.service_proc
    );
    emit_scm_log(&msg);
    SERVICE_DISPATCH_STOPPED.store(0, core::sync::atomic::Ordering::Release);
    let mut argv: [u64; 1] = [entry.service_name];
    // SAFETY: `entry.service_proc` adalah fungsi `LPSERVICE_MAIN_FUNCTIONW` ABI Win64 dari proses service.
    let proc_fn: extern "win64" fn(u32, *mut u64) = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(entry.service_proc).unwrap_or(0),
        ))
    };
    proc_fn(1, argv.as_mut_ptr());
    let parent_pid = crate::platform::syscall::sys_getppid();
    while SERVICE_DISPATCH_STOPPED.load(core::sync::atomic::Ordering::Acquire) == 0 {
        let _ = crate::platform::syscall::sys_futex_wait(
            &SERVICE_DISPATCH_STOPPED,
            0,
            Some(500_000_000),
        );
        if parent_pid > 1 {
            let cur_ppid = crate::platform::syscall::sys_getppid();
            if cur_ppid != parent_pid {
                break;
            }
        }
    }
    set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
    trace_named_call("advapi32.dll", "StartServiceCtrlDispatcherW", 1);
    1
}

/// advapi32_start_service_ctrl_dispatcher_a - Wrapper ANSI `StartServiceCtrlDispatcherA`.
pub(crate) extern "win64" fn advapi32_start_service_ctrl_dispatcher_a(table: *const u8) -> i32 {
    advapi32_start_service_ctrl_dispatcher_w(table)
}

/// advapi32_register_service_ctrl_handler_ex_w - Mengembalikan handle status service sintetis non-nol.
pub(crate) extern "win64" fn advapi32_register_service_ctrl_handler_ex_w(
    service_name: *const u16,
    _handler_proc: u64,
    _context: u64,
) -> u64 {
    let name_bytes = read_opt_wide(service_name);
    let name = utf8_or_empty(name_bytes.as_ref());
    let h = NEXT_SVC_STATUS_HANDLE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut msg = StackWriter::new();
    let _ = writeln!(msg, "[SCM-SVC] RegisterServiceCtrlHandlerExW(\"{name}\") -> 0x{h:X}");
    emit_scm_log(&msg);
    set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
    trace_named_call("advapi32.dll", "RegisterServiceCtrlHandlerExW", h);
    h
}

/// advapi32_register_service_ctrl_handler_w - Wrapper `RegisterServiceCtrlHandlerW`.
pub(crate) extern "win64" fn advapi32_register_service_ctrl_handler_w(
    service_name: *const u16,
    handler_proc: u64,
) -> u64 {
    advapi32_register_service_ctrl_handler_ex_w(service_name, handler_proc, 0)
}

/// advapi32_register_service_ctrl_handler_ex_a - Wrapper ANSI `RegisterServiceCtrlHandlerExA`.
pub(crate) extern "win64" fn advapi32_register_service_ctrl_handler_ex_a(
    service_name: *const u8,
    handler_proc: u64,
    context: u64,
) -> u64 {
    let sw = read_opt_ansi_to_wide(service_name);
    advapi32_register_service_ctrl_handler_ex_w(
        sw.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        handler_proc,
        context,
    )
}

/// advapi32_register_service_ctrl_handler_a - Wrapper ANSI `RegisterServiceCtrlHandlerA`.
pub(crate) extern "win64" fn advapi32_register_service_ctrl_handler_a(
    service_name: *const u8,
    handler_proc: u64,
) -> u64 {
    advapi32_register_service_ctrl_handler_ex_a(service_name, handler_proc, 0)
}

/// advapi32_set_service_status - Mencatat pembaruan `SERVICE_STATUS` dari proses service.
pub(crate) extern "win64" fn advapi32_set_service_status(
    status_handle: u64,
    status_ptr: *const u8,
) -> i32 {
    if status_handle == 0 || status_ptr.is_null() {
        set_last_error_code_inner(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("advapi32.dll", "SetServiceStatus", 0);
        return 0;
    }
    // SAFETY: `status_ptr` non-null dan kontrak `SetServiceStatus` menjamin 28 byte readable.
    let st = unsafe { core::ptr::read_unaligned(status_ptr.cast::<ServiceStatusLayout>()) };
    let mut msg = StackWriter::new();
    let _ = writeln!(
        msg,
        "[SCM-SVC] SetServiceStatus(0x{status_handle:X}, state={}, exit={})",
        st.current_state, st.win32_exit_code
    );
    emit_scm_log(&msg);
    if st.current_state == SERVICE_STOPPED_VALUE {
        SERVICE_DISPATCH_STOPPED.store(1, core::sync::atomic::Ordering::Release);
        let _ = crate::platform::syscall::sys_futex_wake(&SERVICE_DISPATCH_STOPPED, i32::MAX);
    }
    set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
    trace_named_call("advapi32.dll", "SetServiceStatus", 1);
    1
}

/// advapi32_change_service_config2_w - No-op sukses untuk metadata konfigurasi opsional service.
pub(crate) extern "win64" fn advapi32_change_service_config2_w(
    _service: u64,
    _info_level: u32,
    _info: *const u8,
) -> i32 {
    set_last_error_code_inner(Win32Error::ERROR_SUCCESS.0);
    trace_named_call("advapi32.dll", "ChangeServiceConfig2W", 1);
    1
}
