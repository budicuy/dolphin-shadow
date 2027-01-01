// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi WDM `Ps*`, `Mm*`, `Ob*`, `ExAllocatePool*`, `KeAcquireSpinLock*`, `Hal*`, dan handler IRP default.

use super::*;
use super::wdm_core::{KTHREAD_MAGIC, KThreadObject, TRACE_PS_COUNT, trace_ioctl_call};

pub(super) extern "win64" fn ntos_ps_get_current_thread_id() -> u64 {
    u64::from(current_effective_tid())
}

pub(super) extern "win64" fn ntos_ps_get_current_process_id() -> u64 {
    let req = CURRENT_IRP_REQUESTOR_PID.load(Ordering::Acquire);
    let pid = if req != 0 {
        u64::from(req)
    } else {
        u64::from(sys_getpid())
    };
    if TRACE_PS_COUNT.fetch_add(1, Ordering::Relaxed) < 12 {
        log_drv(format_args!("[DRV-PS] PsGetCurrentProcessId() -> {pid}\n"));
    }
    pid
}

pub(super) extern "win64" fn ntos_io_get_requestor_process_id(_irp: *mut Irp) -> u32 {
    let req = CURRENT_IRP_REQUESTOR_PID.load(Ordering::Acquire);
    if req != 0 { req } else { sys_getpid() }
}

pub(super) extern "win64" fn ntos_ps_get_process_id(proc_obj: *const u8) -> u64 {
    let res = if !proc_obj.is_null() {
        let ep = proc_obj.cast::<EProcessObject>();
        // SAFETY: Memeriksa magic `EProcessObject` pada pointer non-null.
        if unsafe { (*ep).magic } == EPROCESS_MAGIC {
            // SAFETY: Terverifikasi `EProcessObject`.
            u64::from(unsafe { (*ep).pid })
        } else {
            ntos_ps_get_current_process_id()
        }
    } else {
        ntos_ps_get_current_process_id()
    };
    if TRACE_PS_COUNT.fetch_add(1, Ordering::Relaxed) < 12 {
        log_drv(format_args!("[DRV-PS] PsGetProcessId(0x{:x}) -> {res}\n", proc_obj.addr()));
    }
    res
}

pub(super) extern "win64" fn ntos_ps_get_process_image_file_name(proc_obj: *const u8) -> *const u8 {
    let ptr = if !proc_obj.is_null() {
        let ep = proc_obj.cast::<EProcessObject>();
        // SAFETY: Memeriksa magic `EProcessObject` pada pointer non-null.
        if unsafe { (*ep).magic } == EPROCESS_MAGIC {
            // SAFETY: Pointer ke `image_name` hidup selama proses driver.
            unsafe { core::ptr::addr_of!((*ep).image_name).cast::<u8>() }
        } else {
            let cur = get_or_create_eprocess(current_effective_pid());
            if cur.is_null() {
                c"System".as_ptr().cast()
            } else {
                // SAFETY: `cur` di-cache di `DRIVER_HOST`.
                unsafe { core::ptr::addr_of!((*cur).image_name).cast::<u8>() }
            }
        }
    } else {
        let ep = get_or_create_eprocess(current_effective_pid());
        if ep.is_null() {
            c"System".as_ptr().cast()
        } else {
            // SAFETY: `ep` adalah `EProcessObject` valid yang di-cache di `DRIVER_HOST`.
            unsafe { core::ptr::addr_of!((*ep).image_name).cast::<u8>() }
        }
    };
    if TRACE_PS_COUNT.fetch_add(1, Ordering::Relaxed) < 12 {
        let mut len = 0usize;
        // SAFETY: `ptr` menunjuk C-string NUL-terminated.
        while len < 15 && unsafe { ptr.add(len).read() } != 0 {
            len += 1;
        }
        // SAFETY: `ptr` valid sepanjang `len`.
        let s = core::str::from_utf8(unsafe { core::slice::from_raw_parts(ptr, len) }).unwrap_or("?");
        log_drv(format_args!(
            "[DRV-PS] PsGetProcessImageFileName(0x{:x}) -> \"{s}\"\n",
            proc_obj.addr()
        ));
    }
    ptr
}

pub(super) extern "win64" fn ntos_ps_get_current_thread() -> *mut u8 {
    let raw = alloc_zeroed(core::mem::size_of::<KThreadObject>()).cast::<KThreadObject>();
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    let pid = current_effective_pid();
    let ep = get_or_create_eprocess(pid);
    // SAFETY: `raw` baru dialokasi `size_of::<KThreadObject>()`.
    unsafe {
        raw.write(KThreadObject {
            magic: KTHREAD_MAGIC,
            tid: current_effective_tid(),
            pid,
            process: ep,
        });
    }
    raw.cast::<u8>()
}

pub(super) extern "win64" fn ntos_ps_get_thread_process(thread: *const u8) -> *const u8 {
    if !thread.is_null() {
        let kt = thread.cast::<KThreadObject>();
        // SAFETY: Cek magic `KThreadObject`.
        if unsafe { (*kt).magic } == KTHREAD_MAGIC && !unsafe { (*kt).process }.is_null() {
            // SAFETY: Terverifikasi `KThreadObject`.
            return unsafe { (*kt).process }.cast::<u8>().cast_const();
        }
    }
    ntos_io_get_current_process()
}

pub(super) extern "win64" fn ntos_ps_get_thread_id(thread: *const u8) -> u64 {
    if !thread.is_null() {
        let kt = thread.cast::<KThreadObject>();
        // SAFETY: Cek magic `KThreadObject`.
        if unsafe { (*kt).magic } == KTHREAD_MAGIC {
            // SAFETY: Terverifikasi `KThreadObject`.
            return u64::from(unsafe { (*kt).tid });
        }
    }
    u64::from(sys_gettid())
}

pub(super) extern "win64" fn ntos_ps_get_thread_process_id(thread: *const u8) -> u64 {
    if !thread.is_null() {
        let kt = thread.cast::<KThreadObject>();
        // SAFETY: Cek magic `KThreadObject`.
        if unsafe { (*kt).magic } == KTHREAD_MAGIC {
            // SAFETY: Terverifikasi `KThreadObject`.
            return u64::from(unsafe { (*kt).pid });
        }
    }
    ntos_ps_get_current_process_id()
}

pub(super) extern "win64" fn ntos_ps_lookup_thread_by_thread_id(tid: u64, out_thread: *mut *mut u8) -> u32 {
    if out_thread.is_null() || tid == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let kt = ntos_ps_get_current_thread();
    if kt.is_null() {
        return STATUS_NO_MEMORY;
    }
    // SAFETY: `kt` baru dialokasi `KThreadObject` dan `out_thread` non-null.
    unsafe {
        (*kt.cast::<KThreadObject>()).tid = u32::try_from(tid & 0xFFFF_FFFF).unwrap_or(1);
        out_thread.write_unaligned(kt);
    }
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_mm_get_physical_memory_ranges() -> *mut u8 {
    let raw = alloc_zeroed(32);
    if !raw.is_null() {
        let total_bytes: u64 = 16u64 * 1024 * 1024 * 1024;
        // SAFETY: `raw` berukuran 32 byte (2 x PHYSICAL_MEMORY_RANGE).
        unsafe {
            raw.cast::<u64>().write_unaligned(0x1000);
            raw.add(8).cast::<u64>().write_unaligned(total_bytes);
        }
    }
    raw
}

pub(super) extern "win64" fn ntos_mm_get_physical_address(va: *const u8) -> u64 {
    u64::try_from(va.addr()).unwrap_or(0)
}

pub(super) extern "win64" fn ntos_mm_get_virtual_for_physical(pa: u64) -> *mut u8 {
    core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(pa).unwrap_or(0))
}

pub(super) extern "win64" fn ntos_mm_copy_memory(
    _target: *mut u8,
    _source: u64,
    _num_bytes: usize,
    _flags: u32,
    num_transferred: *mut usize,
) -> u32 {
    if !num_transferred.is_null() {
        // SAFETY: `num_transferred` non-null writable.
        unsafe { num_transferred.write_unaligned(0) };
    }
    STATUS_UNSUCCESSFUL
}

pub(super) extern "win64" fn ntos_se_locate_process_image_name(
    proc_obj: *const u8,
    out_name_ptr: *mut *mut UnicodeString,
) -> u32 {
    if out_name_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let pid = u32::try_from(ntos_ps_get_process_id(proc_obj) & 0xFFFF_FFFF).unwrap_or(0);
    let root = crate::ipc::namespace::active_ipc_root();
    let img_str = crate::ipc::process_registry::lookup_live_process(&root, pid)
        .and_then(|r| core::str::from_utf8(&r.windows_image_path).ok().map(String::from))
        .unwrap_or_else(|| String::from(r"\Device\HarddiskVolume1\Windows\System32\ntoskrnl.exe"));
    let wide = utf8_to_utf16le(&img_str);
    let byte_len = u16::try_from(wide.len().saturating_mul(2).min(65532)).unwrap_or(65532);
    let units = usize::from(byte_len) / 2;
    let total = core::mem::size_of::<UnicodeString>() + (units + 1) * 2;
    let raw = alloc_zeroed(total);
    if raw.is_null() {
        return STATUS_NO_MEMORY;
    }
    // SAFETY: `raw` berukuran `total`.
    unsafe {
        let str_buf = raw.add(core::mem::size_of::<UnicodeString>()).cast::<u16>();
        if units > 0 {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), str_buf, units);
        }
        str_buf.add(units).write(0);
        raw.cast::<UnicodeString>().write(UnicodeString {
            length: byte_len,
            maximum_length: byte_len.saturating_add(2),
            _pad: 0,
            buffer: u64::try_from(str_buf.addr()).unwrap_or(0),
        });
        out_name_ptr.write_unaligned(raw.cast::<UnicodeString>());
    }
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_ps_get_process_section_base_address(_proc_obj: *const u8) -> u64 {
    0x0000_0001_4000_0000
}

pub(super) extern "win64" fn ntos_io_get_stack_limits(low: *mut u64, high: *mut u64) {
    let sp = (&low as *const *mut u64).addr() as u64;
    // SAFETY: Tulis field non-null.
    unsafe {
        if !low.is_null() {
            low.write_unaligned(sp.saturating_sub(0x40_0000));
        }
        if !high.is_null() {
            high.write_unaligned(sp.saturating_add(0x4_0000));
        }
    }
}

pub(super) extern "win64" fn ntos_ps_get_current_thread_stack_base() -> u64 {
    let x = 0u64;
    ((&x as *const u64).addr() as u64).saturating_add(0x4_0000)
}

pub(super) extern "win64" fn ntos_ps_get_current_thread_stack_limit() -> u64 {
    let x = 0u64;
    ((&x as *const u64).addr() as u64).saturating_sub(0x40_0000)
}

pub(super) extern "win64" fn ntos_ex_set_timer_resolution(_desired: u32, _set: u8) -> u32 {
    10_000
}

pub(super) extern "win64" fn ntos_ob_open_object_by_pointer(
    obj: *mut u8,
    _attrs: u32,
    _access_state: *mut u8,
    _desired_access: u32,
    _obj_type: *const u8,
    _access_mode: i8,
    handle_out: *mut u64,
) -> u32 {
    if handle_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let h = if !obj.is_null() {
        let kev = obj.cast::<KEvent>();
        // SAFETY: Cek tag `KEvent` jika dibuat oleh `IoCreateNotificationEvent`.
        if unsafe { (*kev).header.wait_list_head.flink } == 0x4B45_5654 {
            // SAFETY: Terverifikasi `KEvent` dengan handle Win32.
            unsafe { (*kev).header.wait_list_head.blink }
        } else {
            0x0000_0000_0000_0040
        }
    } else {
        0x0000_0000_0000_0040
    };
    // SAFETY: `handle_out` non-null writable 8 byte.
    unsafe { handle_out.write_unaligned(h) };
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_ob_get_object_type(_obj: *const u8) -> *const u8 {
    DUMMY_PROC_TYPE.0.as_ptr()
}

pub(super) extern "win64" fn ntos_ob_reference_object_by_name(
    _name: *const UnicodeString,
    _attrs: u32,
    _access_state: *mut u8,
    _desired_access: u32,
    _obj_type: *const u8,
    _access_mode: i8,
    _parse_ctx: *mut u8,
    _obj_out: *mut *mut u8,
) -> u32 {
    0xC000_0034 // STATUS_OBJECT_NAME_NOT_FOUND
}

pub(super) extern "win64" fn ntos_mm_allocate_mapping_address(num_bytes: usize, _tag: u32) -> *mut u8 {
    alloc_zeroed(num_bytes.max(4096))
}

pub(super) extern "win64" fn ntos_ps_reference_primary_token(_proc_obj: *const u8) -> *mut u8 {
    DUMMY_TOKEN_TYPE.0.as_ptr().cast_mut()
}

pub(super) extern "win64" fn ntos_rtl_pc_to_file_header(pc: *const u8, base_out: *mut *const u8) -> *const u8 {
    if !base_out.is_null() {
        // SAFETY: `base_out` non-null writable.
        unsafe { base_out.write_unaligned(core::ptr::null()) };
    }
    let _ = pc;
    core::ptr::null()
}

pub(super) extern "win64" fn ntos_ps_lookup_process_by_process_id(
    process_id: u64,
    process_out: *mut *mut u8,
) -> u32 {
    if process_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let pid = u32::try_from(process_id & 0xFFFF_FFFF).unwrap_or(0);
    if pid == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let ep = get_or_create_eprocess(pid);
    if ep.is_null() {
        return STATUS_NO_MEMORY;
    }
    // SAFETY: `process_out` non-null writable 8 byte.
    unsafe { process_out.write_unaligned(ep.cast::<u8>()) };
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_ps_get_process_inherited_from_pid(proc_obj: *const u8) -> u64 {
    if !proc_obj.is_null() {
        let ep = proc_obj.cast::<EProcessObject>();
        // SAFETY: Memeriksa magic `EProcessObject`.
        if unsafe { (*ep).magic } == EPROCESS_MAGIC {
            // SAFETY: Terverifikasi `EProcessObject`.
            return u64::from(unsafe { (*ep).ppid });
        }
    }
    0
}

pub(super) extern "win64" fn ntos_ps_get_process_session_id(proc_obj: *const u8) -> u32 {
    if !proc_obj.is_null() {
        let ep = proc_obj.cast::<EProcessObject>();
        // SAFETY: Memeriksa magic `EProcessObject`.
        if unsafe { (*ep).magic } == EPROCESS_MAGIC {
            // SAFETY: Terverifikasi `EProcessObject`.
            return unsafe { (*ep).session_id };
        }
    }
    1
}

pub(super) extern "win64" fn ntos_ps_get_process_create_time(proc_obj: *const u8) -> i64 {
    if !proc_obj.is_null() {
        let ep = proc_obj.cast::<EProcessObject>();
        // SAFETY: Memeriksa magic `EProcessObject`.
        if unsafe { (*ep).magic } == EPROCESS_MAGIC {
            // SAFETY: Terverifikasi `EProcessObject`.
            return unsafe { (*ep).create_time_100ns } as i64;
        }
    }
    0
}

pub(super) extern "win64" fn ntos_ps_get_process_exit_status(_proc_obj: *const u8) -> u32 {
    0x0000_0103 // STATUS_PENDING
}

pub(super) extern "win64" fn ntos_return_true() -> u8 {
    1
}

pub(super) extern "win64" fn ntos_io_get_current_process() -> *const u8 {
    let ep = get_or_create_eprocess(current_effective_pid());
    let ptr = if ep.is_null() {
        DUMMY_SYS_PROC.0.as_ptr()
    } else {
        ep.cast::<u8>().cast_const()
    };
    trace_ioctl_call("IoGetCurrentProcess", ptr.addr() as u64);
    ptr
}

pub(super) extern "win64" fn ntos_ex_allocate_pool(_pool_type: u32, num_bytes: usize) -> *mut u8 {
    let p = alloc_zeroed(num_bytes);
    trace_ioctl_call("ExAllocatePool", p.addr() as u64);
    p
}

pub(super) extern "win64" fn ntos_ex_allocate_pool_with_tag(
    _pool_type: u32,
    num_bytes: usize,
    _tag: u32,
) -> *mut u8 {
    let p = alloc_zeroed(num_bytes);
    trace_ioctl_call("ExAllocatePoolWithTag", p.addr() as u64);
    p
}

pub(super) extern "win64" fn ntos_ex_free_pool(ptr: *mut u8) {
    free_mem(ptr);
}

pub(super) extern "win64" fn ntos_ex_free_pool_with_tag(ptr: *mut u8, _tag: u32) {
    free_mem(ptr);
}

pub(super) extern "win64" fn ntos_ke_acquire_spin_lock_raise_to_dpc(spin_lock: *mut u64) -> u8 {
    if !spin_lock.is_null() {
        // SAFETY: `spin_lock` non-null 8-byte aligned spinlock.
        let atom = unsafe { &*spin_lock.cast::<AtomicU32>() };
        while atom
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }
    2 // DISPATCH_LEVEL
}

pub(super) extern "win64" fn ntos_ke_release_spin_lock(spin_lock: *mut u64, _old_irql: u8) {
    if !spin_lock.is_null() {
        // SAFETY: `spin_lock` non-null.
        let atom = unsafe { &*spin_lock.cast::<AtomicU32>() };
        atom.store(0, Ordering::Release);
    }
}

pub(super) extern "win64" fn ntos_rtl_compare_unicode_string(
    s1: *const UnicodeString,
    s2: *const UnicodeString,
    case_insensitive: u8,
) -> i32 {
    let a = read_unicode_string(s1).unwrap_or_default();
    let b = read_unicode_string(s2).unwrap_or_default();
    if case_insensitive != 0 {
        let la = a.to_ascii_lowercase();
        let lb = b.to_ascii_lowercase();
        match la.cmp(&lb) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    } else {
        match a.cmp(&b) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    }
}

pub(super) extern "win64" fn ntos_rtl_equal_unicode_string(
    s1: *const UnicodeString,
    s2: *const UnicodeString,
    case_insensitive: u8,
) -> u8 {
    u8::from(ntos_rtl_compare_unicode_string(s1, s2, case_insensitive) == 0)
}

pub(super) extern "win64" fn ntos_io_is_wdm_version_available(major: u8, minor: u8) -> u8 {
    u8::from(major < 6 || (major == 6 && minor == 0))
}

pub(super) extern "win64" fn ntos_ps_get_version(
    major: *mut u32,
    minor: *mut u32,
    build: *mut u32,
    _csd: *mut UnicodeString,
) -> u8 {
    // SAFETY: Tulis field non-null saja.
    unsafe {
        if !major.is_null() {
            major.write_unaligned(10);
        }
        if !minor.is_null() {
            minor.write_unaligned(0);
        }
        if !build.is_null() {
            build.write_unaligned(19045);
        }
    }
    0
}

pub(super) extern "win64" fn ntos_mm_is_address_valid(addr: *const u8) -> u8 {
    let ok = u8::from(!addr.is_null() && addr.addr() >= 0x1_0000 && addr.addr() < 0x0000_7FFF_FFFF_0000);
    trace_ioctl_call("MmIsAddressValid", u64::from(ok));
    ok
}

pub(super) extern "win64" fn ntos_ke_query_active_processor_count_ex(_group: u16) -> u32 {
    crate::platform::hw_info::logical_cpu_count().max(1)
}

pub(super) extern "win64" fn ntos_ke_query_active_processors() -> u64 {
    let n = crate::platform::hw_info::logical_cpu_count().clamp(1, 63);
    (1u64 << n) - 1
}

pub(super) extern "win64" fn ntos_rtl_compare_memory(a: *const u8, b: *const u8, len: usize) -> usize {
    if a.is_null() || b.is_null() {
        return 0;
    }
    for i in 0..len {
        // SAFETY: Pemanggil menjamin `a` dan `b` readable sepanjang `len`.
        if unsafe { a.add(i).read() != b.add(i).read() } {
            return i;
        }
    }
    len
}

pub(super) extern "win64" fn ntos_rtl_random_ex(seed: *mut u32) -> u32 {
    let cur = if seed.is_null() {
        0x1234_5678
    } else {
        // SAFETY: `seed` non-null readable/writable.
        unsafe { seed.read_unaligned() }
    };
    let next = cur.wrapping_mul(0x7FFF_FFC3).wrapping_add(0x7FFF_FFC2) & 0x7FFF_FFFF;
    if !seed.is_null() {
        // SAFETY: `seed` non-null writable.
        unsafe { seed.write_unaligned(next) };
    }
    next
}

pub(super) extern "win64" fn ntos_noop_void() {
    trace_ioctl_call("ntos_noop_void", 0);
}

pub(super) extern "win64" fn ntos_ex_get_previous_mode() -> u8 {
    let mode = u8::from(CURRENT_IRP_REQUESTOR_PID.load(Ordering::Acquire) != 0);
    trace_ioctl_call("ExGetPreviousMode", u64::from(mode));
    mode
}

/// ntos_unhandled_irp - Handler default `DRIVER_OBJECT.MajorFunction[i]` selaras Wine `unhandled_irp`.
/// # Safety
/// Pemanggil wajib meneruskan `irp` null atau pointer `Irp` writable yang valid.
pub unsafe extern "win64" fn ntos_unhandled_irp(_dev: *mut DeviceObject, irp: *mut Irp) -> u32 {
    if !irp.is_null() {
        // SAFETY: `irp` non-null writable.
        unsafe {
            (*irp).io_status.status = STATUS_INVALID_DEVICE_REQUEST;
            (*irp).io_status.information = 0;
        }
        ntos_iof_complete_request(irp, 0);
    }
    STATUS_INVALID_DEVICE_REQUEST
}

pub(super) extern "win64" fn ntos_return_zero() -> u32 {
    trace_ioctl_call("ntos_return_zero", 0);
    STATUS_SUCCESS
}

pub(super) extern "win64" fn hal_ke_query_performance_counter(freq_out: *mut i64) -> i64 {
    if !freq_out.is_null() {
        // SAFETY: `freq_out` non-null writable 8 byte.
        unsafe { freq_out.write_unaligned(10_000_000) };
    }
    i64::try_from(sys_clock_gettime_monotonic_ns().unwrap_or(0) / 100).unwrap_or(0)
}

pub(super) extern "win64" fn hal_ke_stall_execution_processor(microseconds: u32) {
    let _ = sys_nanosleep(u64::from(microseconds).saturating_mul(1_000));
}

pub(super) extern "win64" fn ntos_fallback_stub() -> u32 {
    log_drv(format_args!("[DRV-STUB] unhandled kernel import called!\n"));
    STATUS_SUCCESS
}

