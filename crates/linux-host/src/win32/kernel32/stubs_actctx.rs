// Copyright (c) budicuy by dolphin developer 2026
//! ActCtx, FormatMessageW, EnumProcessModules, dan resolver stub dingin `kernel32.dll`.

use super::*;
use super::stubs::*;
use crate::define_traced_stub;
use crate::runtime::traced_stub::StubReturnKind;

pub(super) extern "win64" fn k32_get_thread_description(_thread: u64, desc_out: *mut *mut u16) -> u32 {
    if desc_out.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    let buf = super::win64_heap_alloc(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        0x0000_0008, // HEAP_ZERO_MEMORY
        2,
    );
    // SAFETY: `desc_out` diverifikasi non-null dan writable 8 byte.
    unsafe { desc_out.write_unaligned(buf.cast::<u16>()) };
    0 // S_OK
}

pub(super) extern "win64" fn k32_cancel_io(h_file: u64) -> i32 {
    // SAFETY: `lp_overlapped` null berarti membatalkan seluruh I/O tertunda milik `h_file`.
    if unsafe { crate::runtime::hid_hook::cancel_hid_overlapped(h_file, core::ptr::null()) }.is_some() {
        super::set_current_last_error(0);
        super::trace_named_call("kernel32.dll", "CancelIo", 1);
        return 1;
    }
    if crate::ipc::named_pipe::cancel_named_pipe_io(h_file, core::ptr::null()).is_some() {
        super::set_current_last_error(0);
        super::trace_named_call("kernel32.dll", "CancelIo", 1);
        return 1;
    }
    if crate::win32::ws2_32::cancel_pending_socket_io(h_file, core::ptr::null()) > 0 {
        super::set_current_last_error(0);
        super::trace_named_call("kernel32.dll", "CancelIo", 1);
        return 1;
    }
    super::set_current_last_error(0);
    super::trace_named_call("kernel32.dll", "CancelIo", 1);
    1
}

extern "win64" fn k32_create_act_ctx(_p_act_ctx: *const u8) -> u64 {
    super::set_current_last_error(0);
    0x6163_7401
}

extern "win64" fn k32_activate_act_ctx(_h_act_ctx: u64, lp_cookie: *mut u64) -> i32 {
    static ONCE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !ONCE.swap(true, core::sync::atomic::Ordering::AcqRel) {
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::from_raw(2),
            b"[ACTCTX] ActivateActCtx called!\n",
        );
    }
    if !lp_cookie.is_null() {
        // SAFETY: `lp_cookie` diverifikasi non-null writable 8 byte.
        unsafe { lp_cookie.write_unaligned(0x6163_0001) };
    }
    super::set_current_last_error(0);
    1
}

extern "win64" fn k32_deactivate_act_ctx(_flags: u32, _cookie: u64) -> i32 {
    super::set_current_last_error(0);
    1
}

extern "win64" fn k32_get_current_act_ctx(lph: *mut u64) -> i32 {
    if !lph.is_null() {
        // SAFETY: `lph` diverifikasi non-null writable 8 byte.
        unsafe { lph.write_unaligned(0) };
    }
    super::set_current_last_error(0);
    1
}

extern "win64" fn k32_add_ref_or_release_act_ctx(_h: u64) {}

extern "win64" fn k32_query_act_ctx_w(
    _flags: u32,
    _h_act_ctx: u64,
    _pv_sub_instance: *const u8,
    info_class: u32,
    pv_buffer: *mut u8,
    cb_buffer: usize,
    pcb_written_or_required: *mut usize,
) -> i32 {
    if info_class == 1 {
        // ActivationContextBasicInformation = 16 bytes on x64
        if !pcb_written_or_required.is_null() {
            // SAFETY: `pcb_written_or_required` diverifikasi non-null writable.
            unsafe { pcb_written_or_required.write_unaligned(16) };
        }
        if pv_buffer.is_null() || cb_buffer < 16 {
            super::set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        // SAFETY: `pv_buffer` writable sepanjang `cb_buffer >= 16`.
        unsafe { core::ptr::write_bytes(pv_buffer, 0, 16) };
        super::set_current_last_error(0);
        return 1;
    }
    super::set_current_last_error(120);
    0
}

extern "win64" fn k32_find_act_ctx_section_string_w(
    _flags: u32,
    _ext_guid: *const u8,
    _section_id: u32,
    _string_to_find: *const u16,
    _returned_data: *mut u8,
) -> i32 {
    super::set_current_last_error(14007); // ERROR_SXS_KEY_NOT_FOUND
    0
}

define_traced_stub!(stub_attach_console, "kernel32.dll", "AttachConsole", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_close_threadpool, "kernel32.dll", "CloseThreadpool", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_cleanup_group, "kernel32.dll", "CloseThreadpoolCleanupGroup", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_cleanup_group_members, "kernel32.dll", "CloseThreadpoolCleanupGroupMembers", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_io, "kernel32.dll", "CloseThreadpoolIo", StubReturnKind::Zero);
define_traced_stub!(stub_convert_fiber_to_thread, "kernel32.dll", "ConvertFiberToThread", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_convert_thread_to_fiber, "kernel32.dll", "ConvertThreadToFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_fiber, "kernel32.dll", "CreateFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool_io, "kernel32.dll", "CreateThreadpoolIo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_waitable_timer_a, "kernel32.dll", "CreateWaitableTimerA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_debug_break, "kernel32.dll", "DebugBreak", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_delete_fiber, "kernel32.dll", "DeleteFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_resource_names_w, "kernel32.dll", "EnumResourceNamesW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_system_firmware_tables, "kernel32.dll", "EnumSystemFirmwareTables", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_system_locales_w, "kernel32.dll", "EnumSystemLocalesW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_flush_console_input_buffer, "kernel32.dll", "FlushConsoleInputBuffer", StubReturnKind::Win32Error(120));
extern "win64" fn k32_format_message_w(
    flags: u32,
    _source: *const u8,
    msg_id: u32,
    _lang_id: u32,
    _buf: *mut u16,
    _size: u32,
    _args: *const u8,
) -> u32 {
    static DUMPED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !DUMPED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        let mut rsp_val: u64 = 0;
        let mut stack_base: u64 = 0;
        // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
        unsafe {
            core::arch::asm!("mov {}, rsp", out(reg) rsp_val, options(nomem, nostack));
            core::arch::asm!("mov {}, gs:[0x08]", out(reg) stack_base, options(nostack, readonly));
        }
        let tid = crate::platform::syscall::sys_gettid();
        let max_words = if stack_base > rsp_val {
            ((stack_base - rsp_val) / 8).min(4096)
        } else {
            512
        };
        let stderr_fd = crate::platform::syscall::FileDescriptor::from_raw(2);
        let push_hex = |dst: &mut [u8], pos: &mut usize, mut v: u64| {
            let mut h = [0u8; 16];
            let mut d = 0usize;
            if v == 0 {
                h[0] = b'0';
                d = 1;
            } else {
                while v > 0 {
                    h[d] = b"0123456789abcdef"[(v & 0xF) as usize];
                    v >>= 4;
                    d += 1;
                }
                h[..d].reverse();
            }
            let c = d.min(dst.len().saturating_sub(*pos));
            dst[*pos..*pos + c].copy_from_slice(&h[..c]);
            *pos += c;
        };
        let push_bytes = |dst: &mut [u8], pos: &mut usize, s: &[u8]| {
            let c = s.len().min(dst.len().saturating_sub(*pos));
            dst[*pos..*pos + c].copy_from_slice(&s[..c]);
            *pos += c;
        };
        let mut hdr = [0u8; 160];
        let mut hp = 0usize;
        push_bytes(&mut hdr, &mut hp, b"[FMTMSG-STK] tid=0x");
        push_hex(&mut hdr, &mut hp, u64::from(tid));
        push_bytes(&mut hdr, &mut hp, b" flags=0x");
        push_hex(&mut hdr, &mut hp, u64::from(flags));
        push_bytes(&mut hdr, &mut hp, b" id=0x");
        push_hex(&mut hdr, &mut hp, u64::from(msg_id));
        push_bytes(&mut hdr, &mut hp, b"\n");
        let _ = crate::platform::syscall::sys_write(stderr_fd, &hdr[..hp]);
        let mut hits = 0usize;
        let _ = super::with_active_runtime(|state| {
            let mods = state.module_loader.modules().entries();
            for w in 0..max_words {
                // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
                let val = unsafe {
                    core::ptr::with_exposed_provenance::<u64>(
                        usize::try_from(rsp_val + w * 8).unwrap_or(0),
                    )
                    .read_unaligned()
                };
                for m in mods {
                    let base = m.handle.0;
                    let sz = u64::from(m.image_size);
                    let end = base.saturating_add(sz);
                    if val >= base && val < end && base >= 0x1_0000_0000 {
                        let rva = val - base;
                        let mut line = [0u8; 192];
                        let mut p = 0usize;
                        push_bytes(&mut line, &mut p, b"[FMTMSG+0x");
                        push_hex(&mut line, &mut p, w * 8);
                        push_bytes(&mut line, &mut p, b"] ");
                        push_bytes(&mut line, &mut p, m.canonical_name.as_slice());
                        push_bytes(&mut line, &mut p, b"+0x");
                        push_hex(&mut line, &mut p, rva);
                        push_bytes(&mut line, &mut p, b"\n");
                        let _ = crate::platform::syscall::sys_write(stderr_fd, &line[..p]);
                        hits += 1;
                        break;
                    }
                }
                if hits >= 45 {
                    break;
                }
            }
        });
    }
    super::set_current_last_error(120);
    0
}
define_traced_stub!(stub_get_console_screen_buffer_info, "kernel32.dll", "GetConsoleScreenBufferInfo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_date_format_w, "kernel32.dll", "GetDateFormatW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_final_path_name_by_handle_a, "kernel32.dll", "GetFinalPathNameByHandleA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_final_path_name_by_handle_w, "kernel32.dll", "GetFinalPathNameByHandleW", StubReturnKind::Win32Error(120));
extern "win64" fn k32_get_locale_info_w(
    _lcid: u32,
    lc_type: u32,
    lc_data: *mut u16,
    cch_data: i32,
) -> i32 {
    super::ext_path_misc::k32_get_locale_info_ex(core::ptr::null(), lc_type, lc_data, cch_data)
}
extern "win64" fn k32_get_logical_processor_information(
    buffer: *mut u8,
    returned_length: *mut u32,
) -> i32 {
    if returned_length.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let logical_cpus = crate::platform::hw_info::logical_cpu_count().max(1);
    let active_mask = crate::platform::hw_info::active_processor_mask();
    // sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION) on x64 = 32 bytes.
    const ENTRY_SIZE: usize = 32;
    let num_entries = usize::try_from(logical_cpus).unwrap_or(1).saturating_add(1);
    let needed = u32::try_from(num_entries.saturating_mul(ENTRY_SIZE)).unwrap_or(u32::MAX);
    // SAFETY: `returned_length` diverifikasi non-null.
    let provided = unsafe { returned_length.read_unaligned() };
    // SAFETY: `returned_length` diverifikasi non-null dan writable 4 byte.
    unsafe { returned_length.write_unaligned(needed) };
    if buffer.is_null() || provided < needed {
        super::set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let mut offset = 0usize;
    for idx in 0..usize::try_from(logical_cpus).unwrap_or(1) {
        // SAFETY: `offset + ENTRY_SIZE <= needed <= provided`.
        unsafe {
            let p = buffer.add(offset);
            core::ptr::write_bytes(p, 0, ENTRY_SIZE);
            p.cast::<u64>().write_unaligned(1u64 << idx.min(63));
            p.add(8).cast::<u32>().write_unaligned(0); // RelationProcessorCore
        }
        offset = offset.saturating_add(ENTRY_SIZE);
    }
    // SAFETY: `offset + ENTRY_SIZE <= needed <= provided`.
    unsafe {
        let p = buffer.add(offset);
        core::ptr::write_bytes(p, 0, ENTRY_SIZE);
        p.cast::<u64>().write_unaligned(active_mask);
        p.add(8).cast::<u32>().write_unaligned(3); // RelationProcessorPackage
    }
    super::set_current_last_error(0);
    1
}
define_traced_stub!(stub_get_system_firmware_table, "kernel32.dll", "GetSystemFirmwareTable", StubReturnKind::Win32Error(120));
#[repr(C)]
#[derive(Clone, Copy)]
struct SystemPowerStatusLayout {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}
const _: () = assert!(core::mem::size_of::<SystemPowerStatusLayout>() == 12);

extern "win64" fn k32_get_system_power_status(out: *mut SystemPowerStatusLayout) -> i32 {
    if out.is_null() {
        super::set_current_last_error(87);
        return 0;
    }
    // SAFETY: `out` non-null writable 12 byte (`SYSTEM_POWER_STATUS`).
    unsafe {
        out.write_unaligned(SystemPowerStatusLayout {
            ac_line_status: 1,       // AC online
            battery_flag: 128,       // No system battery
            battery_life_percent: 255, // Unknown
            system_status_flag: 0,
            battery_life_time: u32::MAX,
            battery_full_life_time: u32::MAX,
        });
    }
    super::set_current_last_error(0);
    1
}
define_traced_stub!(stub_get_system_times, "kernel32.dll", "GetSystemTimes", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_time_format_w, "kernel32.dll", "GetTimeFormatW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_heap_query_information, "kernel32.dll", "HeapQueryInformation", StubReturnKind::Win32Error(120));
pub(crate) extern "win64" fn k32_enum_process_modules(
    _process: u64,
    lph_module: *mut u64,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32 {
    if lpcb_needed.is_null() {
        return 0;
    }
    let handles = crate::runtime::thread::active_peb_enum_ldr_module_bases().unwrap_or_else(|| {
        super::with_active_runtime(|state| {
            let mut out = smallvec::SmallVec::<[u64; 64]>::new();
            for m in state.module_loader.modules().entries() {
                if !out.contains(&m.handle.0) {
                    out.push(m.handle.0);
                }
            }
            out
        })
        .unwrap_or_default()
    });
    let total_bytes = u32::try_from(handles.len().saturating_mul(8)).unwrap_or(u32::MAX);
    // SAFETY: `lpcb_needed` diverifikasi non-null dan writable 4 byte.
    unsafe { lpcb_needed.write_unaligned(total_bytes) };
    if !lph_module.is_null() && cb >= 8 {
        let max_slots = usize::try_from(cb / 8).unwrap_or(0);
        for (idx, &h) in handles.iter().take(max_slots).enumerate() {
            // SAFETY: `idx < max_slots <= cb / 8` berada di dalam buffer `lph_module`.
            unsafe { lph_module.add(idx).write_unaligned(h) };
        }
    }
    1
}

pub(crate) extern "win64" fn k32_enum_process_modules_ex(
    process: u64,
    lph_module: *mut u64,
    cb: u32,
    lpcb_needed: *mut u32,
    _filter_flag: u32,
) -> i32 {
    k32_enum_process_modules(process, lph_module, cb, lpcb_needed)
}
define_traced_stub!(stub_k32_get_mapped_file_name_w, "kernel32.dll", "K32GetMappedFileNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_k32_get_process_image_file_name_w, "kernel32.dll", "K32GetProcessImageFileNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_k32_query_working_set, "kernel32.dll", "K32QueryWorkingSet", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_module32_next_w, "kernel32.dll", "Module32NextW", StubReturnKind::Win32Error(120));
extern "win64" fn k32_open_event_w(
    _desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> u64 {
    if name.is_null() {
        super::set_current_last_error(87);
        return 0;
    }
    let Some(name_buf) = super::read_wide_c_str(name) else {
        super::set_current_last_error(2);
        return 0;
    };
    let Ok(name_str) = core::str::from_utf8(&name_buf) else {
        super::set_current_last_error(2);
        return 0;
    };
    let Some(sync_id) = crate::ipc::shared_sync::open_shared_event(name_str) else {
        super::set_current_last_error(2);
        return 0;
    };
    let raw = super::with_runtime(|state| {
        state
            .handles
            .insert_with_inherit(
                windows_runtime::core::handle_table::HandleEntry::SharedEvent(sync_id),
                inherit_handle != 0,
            )
            .map(|h| h.0)
    })
    .flatten();
    if let Some(h) = raw {
        super::set_current_last_error(0);
        return h;
    }
    crate::ipc::shared_sync::close_shared_sync(sync_id);
    super::set_current_last_error(8);
    0
}

extern "win64" fn k32_open_event_a(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u8,
) -> u64 {
    if name.is_null() {
        super::set_current_last_error(87);
        return 0;
    }
    let Some(s) = super::read_ansi_c_str(name) else {
        super::set_current_last_error(2);
        return 0;
    };
    let mut wide = windows_runtime::core::unicode::utf8_to_utf16le(s);
    wide.push(0);
    k32_open_event_w(desired_access, inherit_handle, wide.as_ptr())
}
define_traced_stub!(stub_open_file_by_id, "kernel32.dll", "OpenFileById", StubReturnKind::Win32Error(120));
extern "win64" fn k32_query_dos_device_w(
    device_name: *const u16,
    target_path: *mut u16,
    max_chars: u32,
) -> u32 {
    if target_path.is_null() || max_chars < 2 {
        super::set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let cap = usize::try_from(max_chars).unwrap_or(0);
    if device_name.is_null() {
        // Multi-SZ list of DOS device names separated by NUL, terminated by double NUL.
        const ENTRIES: &[&str] = &["C:", "D:", "Z:", "NUL", "CON", "PIPE", "MAILSLOT"];
        let mut pos = 0usize;
        for entry in ENTRIES {
            let needed = entry.len() + 2; // string + '\0' + final '\0'
            if pos + needed > cap {
                super::set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            for b in entry.bytes() {
                // SAFETY: `pos < cap`.
                unsafe { target_path.add(pos).write_unaligned(u16::from(b)) };
                pos += 1;
            }
            // SAFETY: `pos < cap`.
            unsafe { target_path.add(pos).write_unaligned(0) };
            pos += 1;
        }
        // SAFETY: `pos < cap`.
        unsafe { target_path.add(pos).write_unaligned(0) };
        pos += 1;
        super::set_current_last_error(0);
        return u32::try_from(pos).unwrap_or(0);
    }
    let target = "\\Device\\HarddiskVolume1";
    if target.len() + 2 > cap {
        super::set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let mut pos = 0usize;
    for b in target.bytes() {
        // SAFETY: `pos < cap`.
        unsafe { target_path.add(pos).write_unaligned(u16::from(b)) };
        pos += 1;
    }
    // SAFETY: `pos + 1 < cap`.
    unsafe {
        target_path.add(pos).write_unaligned(0);
        target_path.add(pos + 1).write_unaligned(0);
    }
    pos += 2;
    super::set_current_last_error(0);
    u32::try_from(pos).unwrap_or(0)
}
define_traced_stub!(stub_queue_user_a_p_c, "kernel32.dll", "QueueUserAPC", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_a, "kernel32.dll", "ReadConsoleA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_input_a, "kernel32.dll", "ReadConsoleInputA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_input_w, "kernel32.dll", "ReadConsoleInputW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_w, "kernel32.dll", "ReadConsoleW", StubReturnKind::Win32Error(120));
extern "win64" fn k32_read_process_memory(
    h_process: u64,
    base_address: u64,
    buffer: *mut u8,
    size: u64,
    bytes_read: *mut u64,
) -> i32 {
    let status = crate::win32::ntdll::process_info::ntdll_nt_read_virtual_memory(
        h_process,
        base_address,
        buffer,
        size,
        bytes_read,
    );
    if status == 0 {
        set_current_last_error(0);
        super::trace_named_call("kernel32.dll", "ReadProcessMemory", 1);
        1
    } else {
        set_current_last_error(299); // ERROR_PARTIAL_COPY
        super::trace_named_call("kernel32.dll", "ReadProcessMemory", 0);
        0
    }
}
define_traced_stub!(stub_rtl_add_function_table, "kernel32.dll", "RtlAddFunctionTable", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_capture_stack_back_trace, "kernel32.dll", "RtlCaptureStackBackTrace", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_unwind, "kernel32.dll", "RtlUnwind", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_console_text_attribute, "kernel32.dll", "SetConsoleTextAttribute", StubReturnKind::Win32Error(120));

extern "win64" fn k32_dos_date_time_to_file_time(
    fat_date: u16,
    fat_time: u16,
    ft_out: *mut u64,
) -> i32 {
    if ft_out.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let year = i64::from((fat_date >> 9) & 0x7F) + 1980;
    let month = i64::from((fat_date >> 5) & 0x0F);
    let day = i64::from(fat_date & 0x1F);
    let hour = i64::from((fat_time >> 11) & 0x1F);
    let minute = i64::from((fat_time >> 5) & 0x3F);
    let second = i64::from((fat_time & 0x1F) * 2);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_unix = era * 146_097 + doe - 719_468;
    let secs_unix = days_unix * 86_400 + hour * 3600 + minute * 60 + second;
    let ticks = (secs_unix + 11_644_473_600i64).saturating_mul(10_000_000);
    // SAFETY: `ft_out` diverifikasi non-null writable 8 byte.
    unsafe { ft_out.write_unaligned(u64::try_from(ticks.max(0)).unwrap_or(0)) };
    1
}
define_traced_stub!(stub_is_thread_a_fiber, "kernel32.dll", "IsThreadAFiber", StubReturnKind::Zero);
define_traced_stub!(stub_read_file_ex, "kernel32.dll", "ReadFileEx", StubReturnKind::Zero);
define_traced_stub!(stub_enum_ui_languages_w, "kernel32.dll", "EnumUILanguagesW", StubReturnKind::Zero);
extern "win64" fn stub_get_system_default_lang_id() -> u16 {
    0x0409
}
define_traced_stub!(stub_set_file_attributes_a, "kernel32.dll", "SetFileAttributesA", StubReturnKind::Zero);
define_traced_stub!(stub_virtual_unlock, "kernel32.dll", "VirtualUnlock", StubReturnKind::Zero);
define_traced_stub!(stub_setup_comm, "kernel32.dll", "SetupComm", StubReturnKind::Zero);
define_traced_stub!(stub_get_comm_timeouts, "kernel32.dll", "GetCommTimeouts", StubReturnKind::Zero);
define_traced_stub!(stub_set_comm_mask, "kernel32.dll", "SetCommMask", StubReturnKind::Zero);
define_traced_stub!(stub_query_dos_device_a, "kernel32.dll", "QueryDosDeviceA", StubReturnKind::Zero);
define_traced_stub!(stub_module32_first, "kernel32.dll", "Module32First", StubReturnKind::Zero);
define_traced_stub!(stub_module32_next, "kernel32.dll", "Module32Next", StubReturnKind::Zero);
define_traced_stub!(stub_wow64_revert_fs_redir, "kernel32.dll", "Wow64RevertWow64FsRedirection", StubReturnKind::Zero);
define_traced_stub!(stub_get_firmware_env_var_a, "kernel32.dll", "GetFirmwareEnvironmentVariableA", StubReturnKind::Zero);
extern "win64" fn k32_get_volume_information_a(
    root: *const u8,
    vol_name: *mut u8,
    vol_size: u32,
    serial: *mut u32,
    max_comp: *mut u32,
    fs_flags: *mut u32,
    fs_name: *mut u8,
    fs_size: u32,
) -> i32 {
    let mut root_w = [0u16; 64];
    let root_ptr = if root.is_null() {
        core::ptr::null()
    } else if let Some(s) = super::read_ansi_c_str(root) {
        let mut n = 0usize;
        for b in s.bytes() {
            if n + 1 >= root_w.len() {
                break;
            }
            root_w[n] = u16::from(b);
            n += 1;
        }
        root_w[n] = 0;
        root_w.as_ptr()
    } else {
        core::ptr::null()
    };
    let mut vol_w = [0u16; 260];
    let mut fs_w = [0u16; 64];
    let ok = super::ext_env::k32_get_volume_info_w(
        root_ptr,
        if vol_name.is_null() { core::ptr::null_mut() } else { vol_w.as_mut_ptr() },
        if vol_name.is_null() { 0 } else { 260 },
        serial,
        max_comp,
        fs_flags,
        if fs_name.is_null() { core::ptr::null_mut() } else { fs_w.as_mut_ptr() },
        if fs_name.is_null() { 0 } else { 64 },
    );
    if ok != 0 {
        if !vol_name.is_null() && vol_size > 0 {
            let cap = usize::try_from(vol_size).unwrap_or(0).saturating_sub(1);
            let mut i = 0usize;
            while i < cap && i < vol_w.len() && vol_w[i] != 0 {
                // SAFETY: `i < cap < vol_size`.
                unsafe { vol_name.add(i).write(u8::try_from(vol_w[i]).unwrap_or(b'?')) };
                i += 1;
            }
            // SAFETY: `i < vol_size`.
            unsafe { vol_name.add(i).write(0) };
        }
        if !fs_name.is_null() && fs_size > 0 {
            let cap = usize::try_from(fs_size).unwrap_or(0).saturating_sub(1);
            let mut i = 0usize;
            while i < cap && i < fs_w.len() && fs_w[i] != 0 {
                // SAFETY: `i < cap < fs_size`.
                unsafe { fs_name.add(i).write(u8::try_from(fs_w[i]).unwrap_or(b'?')) };
                i += 1;
            }
            // SAFETY: `i < fs_size`.
            unsafe { fs_name.add(i).write(0) };
        }
    }
    ok
}
define_traced_stub!(stub_get_cp_info_ex_w, "kernel32.dll", "GetCPInfoExW", StubReturnKind::Zero);
define_traced_stub!(stub_set_file_information_by_handle, "kernel32.dll", "SetFileInformationByHandle", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_thread_context, "kernel32.dll", "SetThreadContext", StubReturnKind::Win32Error(120));
extern "win64" fn k32_set_thread_stack_guarantee(stack_size_in_bytes: *mut u32) -> i32 {
    if stack_size_in_bytes.is_null() {
        set_current_last_error(87);
        return 0;
    }
    // SAFETY: Pemanggil `SetThreadStackGuarantee` menjamin 4 byte writable.
    unsafe {
        let req = stack_size_in_bytes.read_unaligned();
        stack_size_in_bytes.write_unaligned(req.max(4096));
    }
    1
}
define_traced_stub!(stub_set_threadpool_thread_maximum, "kernel32.dll", "SetThreadpoolThreadMaximum", StubReturnKind::Zero);
define_traced_stub!(stub_start_threadpool_io, "kernel32.dll", "StartThreadpoolIo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_switch_to_fiber, "kernel32.dll", "SwitchToFiber", StubReturnKind::Win32Error(120));

define_traced_stub!(stub_terminate_thread, "kernel32.dll", "TerminateThread", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_thread32_next, "kernel32.dll", "Thread32Next", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_virtual_protect_ex, "kernel32.dll", "VirtualProtectEx", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_wow64_disable_wow64_fs_redirection, "kernel32.dll", "Wow64DisableWow64FsRedirection", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_wow64_enable_wow64_fs_redirection, "kernel32.dll", "Wow64EnableWow64FsRedirection", StubReturnKind::One);

/// resolve_kernel32_stub - Mengembalikan alamat stub terinstrumentasi untuk simbol dingin `kernel32.dll`.
pub fn resolve_kernel32_stub(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ActivateActCtx" => (k32_activate_act_ctx as *const ()).addr(),
        "AddRefActCtx" | "ReleaseActCtx" => (k32_add_ref_or_release_act_ctx as *const ()).addr(),
        "CreateActCtxA" | "CreateActCtxW" => (k32_create_act_ctx as *const ()).addr(),
        "DeactivateActCtx" => (k32_deactivate_act_ctx as *const ()).addr(),
        "FindActCtxSectionStringW" => (k32_find_act_ctx_section_string_w as *const ()).addr(),
        "GetCurrentActCtx" => (k32_get_current_act_ctx as *const ()).addr(),
        "QueryActCtxW" => (k32_query_act_ctx_w as *const ()).addr(),
        "AttachConsole" => (stub_attach_console as *const ()).addr(),
        "CancelIo" => (k32_cancel_io as *const ()).addr(),
        "CloseThreadpool" => (stub_close_threadpool as *const ()).addr(),
        "CloseThreadpoolCleanupGroup" => (stub_close_threadpool_cleanup_group as *const ()).addr(),
        "CloseThreadpoolCleanupGroupMembers" => (stub_close_threadpool_cleanup_group_members as *const ()).addr(),
        "CloseThreadpoolIo" => (stub_close_threadpool_io as *const ()).addr(),
        "CloseThreadpoolTimer" => (crate::win32::kernel32::k32_close_threadpool_timer as *const ()).addr(),
        "CloseThreadpoolWait" => (crate::win32::kernel32::k32_close_threadpool_wait as *const ()).addr(),
        "CloseThreadpoolWork" => (crate::win32::kernel32::k32_close_threadpool_work as *const ()).addr(),
        "ConvertFiberToThread" => (stub_convert_fiber_to_thread as *const ()).addr(),
        "ConvertThreadToFiber" => (stub_convert_thread_to_fiber as *const ()).addr(),
        "CopyFileW" => (crate::win32::kernel32::k32_copy_file_w as *const ()).addr(),
        "CreateFiber" => (stub_create_fiber as *const ()).addr(),
        "CreateThreadpool" => (k32_create_threadpool as *const ()).addr(),
        "CreateThreadpoolCleanupGroup" => (k32_create_threadpool_cleanup_group as *const ()).addr(),
        "CreateThreadpoolIo" => (stub_create_threadpool_io as *const ()).addr(),
        "CreateThreadpoolTimer" => (crate::win32::kernel32::k32_create_threadpool_timer as *const ()).addr(),
        "CreateThreadpoolWait" => (crate::win32::kernel32::k32_create_threadpool_wait as *const ()).addr(),
        "CreateThreadpoolWork" => (crate::win32::kernel32::k32_create_threadpool_work as *const ()).addr(),
        "CreateWaitableTimerA" => (stub_create_waitable_timer_a as *const ()).addr(),
        "DebugBreak" => (stub_debug_break as *const ()).addr(),
        "DeleteFiber" => (stub_delete_fiber as *const ()).addr(),
        "EnumResourceNamesW" => (stub_enum_resource_names_w as *const ()).addr(),
        "EnumSystemFirmwareTables" => (stub_enum_system_firmware_tables as *const ()).addr(),
        "EnumSystemLocalesW" => (stub_enum_system_locales_w as *const ()).addr(),
        "FileTimeToLocalFileTime" => (k32_file_time_to_local_file_time as *const ()).addr(),
        "FileTimeToSystemTime" => (k32_file_time_to_system_time as *const ()).addr(),
        "FindResourceA" => (super::k32_find_resource_a as *const ()).addr(),
        "FindResourceExA" => (super::k32_find_resource_ex_a as *const ()).addr(),
        "FindResourceExW" => (super::resources::k32_find_resource_ex_w as *const ()).addr(),
        "FindResourceW" => (super::resources::k32_find_resource_w as *const ()).addr(),
        "CancelSynchronousIo" => (super::k32_cancel_synchronous_io as *const ()).addr(),
        "GetCurrentThreadStackLimits" => (super::k32_get_current_thread_stack_limits as *const ()).addr(),
        "K32EnumDeviceDrivers" => (super::k32_enum_device_drivers as *const ()).addr(),
        "K32GetDeviceDriverBaseNameW" => (super::k32_get_device_driver_base_name_w as *const ()).addr(),
        "wine_get_unix_file_name" => (super::resources::k32_wine_get_unix_file_name as *const ()).addr(),
        "wine_get_dos_file_name" => (super::resources::k32_wine_get_dos_file_name as *const ()).addr(),
        "ReadDirectoryChangesW" => (super::resources::k32_read_directory_changes_w as *const ()).addr(),
        "GetSystemWow64DirectoryW" => (super::resources::k32_get_system_wow64_directory_w as *const ()).addr(),
        "GetSystemWindowsDirectoryW" => (super::resources::k32_get_system_windows_directory_w as *const ()).addr(),
        "IsBadCodePtr" => (super::resources::k32_is_bad_code_ptr as *const ()).addr(),
        "GlobalAddAtomW" => (super::resources::k32_global_add_atom_w as *const ()).addr(),
        "GlobalFindAtomW" => (super::resources::k32_global_find_atom_w as *const ()).addr(),
        "CreateJobObjectA" => (super::resources::k32_create_job_object_a as *const ()).addr(),
        "FlsGetValue2" => (super::win64_fls_get_value as *const ()).addr(),
        "FlushConsoleInputBuffer" => (stub_flush_console_input_buffer as *const ()).addr(),
        "FormatMessageW" => (k32_format_message_w as *const ()).addr(),
        "GetConsoleScreenBufferInfo" => (stub_get_console_screen_buffer_info as *const ()).addr(),
        "GetDateFormatW" => (stub_get_date_format_w as *const ()).addr(),
        "GetDynamicTimeZoneInformation" => (k32_get_dynamic_time_zone_information as *const ()).addr(),
        "GetFileInformationByHandle" => (k32_get_file_information_by_handle as *const ()).addr(),
        "GetFinalPathNameByHandleA" => (stub_get_final_path_name_by_handle_a as *const ()).addr(),
        "GetFinalPathNameByHandleW" => (stub_get_final_path_name_by_handle_w as *const ()).addr(),
        "GetLocaleInfoW" => (k32_get_locale_info_w as *const ()).addr(),
        "GetLogicalProcessorInformation" => (k32_get_logical_processor_information as *const ()).addr(),
        "GetLogicalProcessorInformationEx" => (k32_get_logical_processor_information_ex as *const ()).addr(),
        "GetOverlappedResult" => (k32_get_overlapped_result as *const ()).addr(),
        "GetProcessInformation" => (k32_get_process_information as *const ()).addr(),
        "GetSystemFirmwareTable" => (stub_get_system_firmware_table as *const ()).addr(),
        "GetSystemPowerStatus" => (k32_get_system_power_status as *const ()).addr(),
        "GetSystemTimePreciseAsFileTime" => (super::win64_get_system_time_as_file_time as *const ()).addr(),
        "GetSystemTimes" => (stub_get_system_times as *const ()).addr(),
        "GetTempPath2W" => (super::win64_get_temp_path_w as *const ()).addr(),
        "GetThreadContext" => (crate::runtime::thread::suspend::k32_get_thread_context as *const ()).addr(),
        "GetThreadDescription" => (k32_get_thread_description as *const ()).addr(),
        "GetThreadInformation" => (k32_get_thread_information as *const ()).addr(),
        "GetTimeFormatW" => (stub_get_time_format_w as *const ()).addr(),
        "GlobalMemoryStatus" => (k32_global_memory_status as *const ()).addr(),
        "HeapQueryInformation" => (stub_heap_query_information as *const ()).addr(),
        "K32EnumProcessModules" => (k32_enum_process_modules as *const ()).addr(),
        "K32EnumProcessModulesEx" => (k32_enum_process_modules_ex as *const ()).addr(),
        "K32GetMappedFileNameW" => (stub_k32_get_mapped_file_name_w as *const ()).addr(),
        "K32GetProcessImageFileNameW" => (stub_k32_get_process_image_file_name_w as *const ()).addr(),
        "K32QueryWorkingSet" => (stub_k32_query_working_set as *const ()).addr(),
        "LoadResource" => (super::k32_load_resource as *const ()).addr(),
        "LockResource" => (super::k32_lock_resource as *const ()).addr(),
        "Module32NextW" => (stub_module32_next_w as *const ()).addr(),
        "MoveFileExW" => (crate::win32::kernel32::k32_move_file_ex_w as *const ()).addr(),
        "MoveFileW" => (crate::win32::kernel32::k32_move_file_w as *const ()).addr(),
        "OpenEventA" => (k32_open_event_a as *const ()).addr(),
        "OpenEventW" => (k32_open_event_w as *const ()).addr(),
        "OpenFileById" => (stub_open_file_by_id as *const ()).addr(),
        "OpenFileMappingW" => (super::k32_open_file_mapping_w as *const ()).addr(),
        "OpenThread" => (super::win64_open_thread as *const ()).addr(),
        "PeekNamedPipe" => (crate::ipc::named_pipe::k32_peek_named_pipe as *const ()).addr(),
        "QueryDosDeviceW" => (k32_query_dos_device_w as *const ()).addr(),
        "QueueUserAPC" => (stub_queue_user_a_p_c as *const ()).addr(),
        "ReadConsoleA" => (stub_read_console_a as *const ()).addr(),
        "ReadConsoleInputA" => (stub_read_console_input_a as *const ()).addr(),
        "ReadConsoleInputW" => (stub_read_console_input_w as *const ()).addr(),
        "ReadConsoleW" => (stub_read_console_w as *const ()).addr(),
        "ReadProcessMemory" => (k32_read_process_memory as *const ()).addr(),
        "RegisterWaitForSingleObject" => (crate::win32::kernel32::k32_register_wait_for_single_object as *const ()).addr(),
        "PathCchCombineEx" => (crate::win32::kernel32::k32_path_cch_combine_ex as *const ()).addr(),
        "PathCchRemoveFileSpec" => (crate::win32::kernel32::k32_path_cch_remove_file_spec as *const ()).addr(),
        "ReplaceFileA" => (crate::win32::kernel32::k32_replace_file_a as *const ()).addr(),
        "ReplaceFileW" => (crate::win32::kernel32::k32_replace_file_w as *const ()).addr(),
        "RtlAddFunctionTable" => (stub_rtl_add_function_table as *const ()).addr(),
        "RtlCaptureStackBackTrace" => (stub_rtl_capture_stack_back_trace as *const ()).addr(),
        "RtlRestoreContext" => (super::win64_rtl_restore_context as *const ()).addr(),
        "RtlUnwind" => (stub_rtl_unwind as *const ()).addr(),
        "SetConsoleTextAttribute" => (stub_set_console_text_attribute as *const ()).addr(),
        "SetFileInformationByHandle" => (stub_set_file_information_by_handle as *const ()).addr(),
        "DosDateTimeToFileTime" => (k32_dos_date_time_to_file_time as *const ()).addr(),
        "OpenMutexW" => (super::sync::win64_open_mutex_w as *const ()).addr(),
        "IsThreadAFiber" => (stub_is_thread_a_fiber as *const ()).addr(),
        "ReadFileEx" => (stub_read_file_ex as *const ()).addr(),
        "EnumUILanguagesW" => (stub_enum_ui_languages_w as *const ()).addr(),
        "GetSystemDefaultLangID" => (stub_get_system_default_lang_id as *const ()).addr(),
        "SetFileAttributesA" => (stub_set_file_attributes_a as *const ()).addr(),
        "OpenSemaphoreW" => (super::sync::win64_open_semaphore_w as *const ()).addr(),
        "VirtualUnlock" => (stub_virtual_unlock as *const ()).addr(),
        "SetupComm" => (stub_setup_comm as *const ()).addr(),
        "GetCommTimeouts" => (stub_get_comm_timeouts as *const ()).addr(),
        "SetCommMask" => (stub_set_comm_mask as *const ()).addr(),
        "QueryDosDeviceA" => (stub_query_dos_device_a as *const ()).addr(),
        "Module32First" => (stub_module32_first as *const ()).addr(),
        "Module32Next" => (stub_module32_next as *const ()).addr(),
        "Wow64RevertWow64FsRedirection" => (stub_wow64_revert_fs_redir as *const ()).addr(),
        "GetFirmwareEnvironmentVariableA" => (stub_get_firmware_env_var_a as *const ()).addr(),
        "GetVolumeInformationA" => (k32_get_volume_information_a as *const ()).addr(),
        "GetCPInfoExW" => (stub_get_cp_info_ex_w as *const ()).addr(),

        "SetProcessInformation" => (k32_set_process_information as *const ()).addr(),
        "SetThreadContext" => (stub_set_thread_context as *const ()).addr(),
        "SetThreadDescription" => (k32_set_thread_description as *const ()).addr(),
        "SetThreadInformation" => (k32_set_thread_information as *const ()).addr(),
        "SetThreadStackGuarantee" => (k32_set_thread_stack_guarantee as *const ()).addr(),
        "SetThreadpoolThreadMaximum" => (stub_set_threadpool_thread_maximum as *const ()).addr(),
        "SetThreadpoolThreadMinimum" => (k32_set_threadpool_thread_minimum as *const ()).addr(),
        "SetThreadpoolTimer" => (crate::win32::kernel32::k32_set_threadpool_timer as *const ()).addr(),
        "SetThreadpoolWait" => (crate::win32::kernel32::k32_set_threadpool_wait as *const ()).addr(),
        "SetWaitableTimer" => (crate::win32::kernel32::k32_set_waitable_timer as *const ()).addr(),
        "SizeofResource" => (super::k32_sizeof_resource as *const ()).addr(),
        "StartThreadpoolIo" => (stub_start_threadpool_io as *const ()).addr(),
        "SubmitThreadpoolWork" => (crate::win32::kernel32::k32_submit_threadpool_work as *const ()).addr(),
        "SuspendThread" => (crate::runtime::thread::suspend::k32_suspend_thread as *const ()).addr(),
        "SwitchToFiber" => (stub_switch_to_fiber as *const ()).addr(),
        "SystemTimeToFileTime" => (k32_system_time_to_file_time as *const ()).addr(),
        "SystemTimeToTzSpecificLocalTime" => {
            (k32_system_time_to_tz_specific_local_time as *const ()).addr()
        }
        "TerminateThread" => (stub_terminate_thread as *const ()).addr(),
        "Thread32Next" => (stub_thread32_next as *const ()).addr(),
        "VirtualProtectEx" => (stub_virtual_protect_ex as *const ()).addr(),
        "VirtualQueryEx" => (super::memory::win64_virtual_query_ex as *const ()).addr(),
        "Wow64DisableWow64FsRedirection" => (stub_wow64_disable_wow64_fs_redirection as *const ()).addr(),
        "Wow64EnableWow64FsRedirection" => (stub_wow64_enable_wow64_fs_redirection as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
