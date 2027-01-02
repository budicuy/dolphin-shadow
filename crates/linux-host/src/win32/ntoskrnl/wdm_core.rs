// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi inti WDM (`Rtl*String`, `IoCreateDevice*`, `KeEvent`, `KeGuardedMutex`, `PsCreateSystemThread`, `KeWait*`).

use super::*;
use crate::win32::guest_mem;

// --- Core WDM runtime implementations ---

pub(super) extern "win64" fn ntos_rtl_init_unicode_string(dest: *mut UnicodeString, src: *const u16) {
    crate::win32::ntdll::ntdll_rtl_init_unicode_string(
        dest.cast::<crate::runtime::process_manager::UnicodeStringLayout>(),
        src,
    );
}

pub(super) extern "win64" fn ntos_rtl_init_ansi_string(dest: *mut AnsiString, src: *const u8) {
    if dest.is_null() {
        return;
    }
    let mut len = 0usize;
    if !src.is_null() {
        while len < 65534 {
            // SAFETY: Pemanggil menjamin `src` C-string NUL-terminated.
            if unsafe { guest_mem::read_opt(src.add(len)) }.unwrap_or(0) == 0 {
                break;
            }
            len += 1;
        }
    }
    let blen = u16::try_from(len).unwrap_or(u16::MAX - 1);
    let max_len = if src.is_null() { 0 } else { blen.saturating_add(1) };
    // SAFETY: `dest` non-null writable 16 byte.
    unsafe {
        guest_mem::write_opt(
            dest,
            AnsiString {
                length: blen,
                maximum_length: max_len,
                _pad: 0,
                buffer: u64::try_from(src.addr()).unwrap_or(0),
            },
        );
    }
}

pub(super) extern "win64" fn ntos_rtl_unicode_string_to_ansi_string(
    dest: *mut AnsiString,
    src: *const UnicodeString,
    allocate_dest: u8,
) -> u32 {
    if dest.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(text) = read_unicode_string(src) else {
        return STATUS_INVALID_PARAMETER;
    };
    let bytes = text.as_bytes();
    let blen = u16::try_from(bytes.len().min(65534)).unwrap_or(65534);
    let n = usize::from(blen);
    if allocate_dest != 0 {
        let buf = alloc_zeroed(n + 1);
        if buf.is_null() {
            return STATUS_NO_MEMORY;
        }
        if n > 0 {
            // SAFETY: `buf` baru dialokasi `n + 1` byte.
            unsafe { guest_mem::copy_to_guest(buf, n, &bytes[..n]) };
        }
        // SAFETY: `dest` non-null writable.
        unsafe {
            guest_mem::write_opt(
                dest,
                AnsiString {
                    length: blen,
                    maximum_length: blen.saturating_add(1),
                    _pad: 0,
                    buffer: u64::try_from(buf.addr()).unwrap_or(0),
                },
            );
        }
    } else {
        // SAFETY: `dest` non-null readable/writable.
        let Some(mut cur) = (unsafe { guest_mem::read_opt(dest) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        if cur.buffer == 0 || usize::from(cur.maximum_length) <= n {
            return 0x8000_0005; // STATUS_BUFFER_OVERFLOW
        }
        let dst_ptr = core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(cur.buffer).unwrap_or(0),
        );
        // SAFETY: `cur.maximum_length > n`.
        unsafe {
            let written = guest_mem::copy_to_guest(dst_ptr, n, &bytes[..n]);
            guest_mem::write_opt(dst_ptr.add(written), 0u8);
        }
        cur.length = blen;
        // SAFETY: `dest` non-null writable.
        unsafe { guest_mem::write_opt(dest, cur) };
    }
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_rtl_ansi_string_to_unicode_string(
    dest: *mut UnicodeString,
    src: *const AnsiString,
    allocate_dest: u8,
) -> u32 {
    if dest.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `src` non-null readable.
    let Some(s) = (unsafe { guest_mem::read_opt(src) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let text_bytes = if s.buffer == 0 || s.length == 0 {
        &[][..]
    } else {
        let ptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(s.buffer).unwrap_or(0));
        // SAFETY: `s.buffer` valid sepanjang `s.length`.
        unsafe { guest_mem::guest_bytes(ptr, usize::from(s.length)) }.unwrap_or(&[])
    };
    let text = core::str::from_utf8(text_bytes).unwrap_or("");
    let wide = utf8_to_utf16le(text);
    let byte_len = u16::try_from(wide.len().saturating_mul(2).min(65532)).unwrap_or(65532);
    let units = usize::from(byte_len) / 2;
    if allocate_dest != 0 {
        let buf = alloc_zeroed((units + 1) * 2).cast::<u16>();
        if buf.is_null() {
            return STATUS_NO_MEMORY;
        }
        if units > 0 {
            // SAFETY: `buf` baru dialokasi `(units + 1) * 2` byte.
            unsafe { guest_mem::copy_to_guest(buf, units, &wide[..units]) };
        }
        // SAFETY: `dest` non-null writable.
        unsafe {
            guest_mem::write_opt(
                dest,
                UnicodeString {
                    length: byte_len,
                    maximum_length: byte_len.saturating_add(2),
                    _pad: 0,
                    buffer: u64::try_from(buf.addr()).unwrap_or(0),
                },
            );
        }
    } else {
        // SAFETY: `dest` non-null readable/writable.
        let Some(mut cur) = (unsafe { guest_mem::read_opt(dest) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        if cur.buffer == 0 || cur.maximum_length < byte_len.saturating_add(2) {
            return 0x8000_0005;
        }
        let dst = core::ptr::with_exposed_provenance_mut::<u16>(
            usize::try_from(cur.buffer).unwrap_or(0),
        );
        // SAFETY: `cur.maximum_length >= byte_len + 2`.
        unsafe {
            let written = guest_mem::copy_to_guest(dst, units, &wide[..units]);
            guest_mem::write_opt(dst.add(written), 0u16);
        }
        cur.length = byte_len;
        // SAFETY: `dest` non-null writable.
        unsafe { guest_mem::write_opt(dest, cur) };
    }
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_rtl_free_ansi_string(s: *mut AnsiString) {
    // SAFETY: `s` dicek null oleh `guest_mem::read_opt`.
    let Some(val) = (unsafe { guest_mem::read_opt(s) }) else {
        return;
    };
    if val.buffer != 0 {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(val.buffer).unwrap_or(0),
        );
        free_mem(ptr);
    }
    // SAFETY: `s` non-null writable.
    unsafe { guest_mem::write_opt(s, AnsiString::default()) };
}

pub(super) extern "win64" fn ntos_rtl_free_unicode_string(s: *mut UnicodeString) {
    // SAFETY: `s` dicek null oleh `guest_mem::read_opt`.
    let Some(val) = (unsafe { guest_mem::read_opt(s) }) else {
        return;
    };
    if val.buffer != 0 {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(val.buffer).unwrap_or(0),
        );
        free_mem(ptr);
    }
    // SAFETY: `s` non-null writable.
    unsafe { guest_mem::write_opt(s, UnicodeString::default()) };
}

pub(super) extern "win64" fn ntos_mm_get_system_routine_address(name: *const UnicodeString) -> u64 {
    let Some(sym) = read_unicode_string(name) else {
        return 0;
    };
    if matches!(
        sym.as_str(),
        "MmMapIoSpaceEx" | "KeRemoveQueueApc" | "IoQueryFullDriverPath"
    ) {
        log_drv(format_args!("[DRV] MmGetSystemRoutineAddress(\"{sym}\") -> 0x0 (not found)\n"));
        return 0;
    }
    let addr = resolve_ntoskrnl_symbol(SymbolLookup::Name(sym.as_str()))
        .or_else(|| resolve_hal_symbol(SymbolLookup::Name(sym.as_str())))
        .map_or(0, VirtualAddress::as_u64);
    log_drv(format_args!("[DRV] MmGetSystemRoutineAddress(\"{sym}\") -> 0x{addr:x}\n"));
    addr
}

pub(super) extern "win64" fn ntos_io_create_device(
    driver: *mut DriverObject,
    device_ext_size: u32,
    device_name: *const UnicodeString,
    device_type: u32,
    device_chars: u32,
    _exclusive: u8,
    device_object_out: *mut *mut DeviceObject,
) -> u32 {
    if driver.is_null() || device_object_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let ext_sz = usize::try_from(device_ext_size).unwrap_or(0);
    let total = core::mem::size_of::<DeviceObject>().saturating_add(ext_sz);
    let raw = alloc_zeroed(total);
    if raw.is_null() {
        return STATUS_NO_MEMORY;
    }
    let dev = raw.cast::<DeviceObject>();
    let ext_addr = if ext_sz > 0 {
        u64::try_from(raw.addr().saturating_add(core::mem::size_of::<DeviceObject>())).unwrap_or(0)
    } else {
        0
    };
    // SAFETY: `driver` dan `dev` non-null writable.
    unsafe {
        let prev_dev = (*driver).device_object;
        guest_mem::write_opt(
            dev,
            DeviceObject {
                driver_object: u64::try_from(driver.addr()).unwrap_or(0),
                next_device: prev_dev,
                characteristics: device_chars,
                device_extension: ext_addr,
                device_type,
                stack_size: 1,
                ..DeviceObject::default()
            },
        );
        (*driver).device_object = u64::try_from(dev.addr()).unwrap_or(0);
        guest_mem::write_opt(device_object_out, dev);
    }
    let name_str = read_unicode_string(device_name).unwrap_or_default();
    let norm = strip_device_prefix_lower(&name_str);
    DRIVER_HOST.lock().devices.push(RegisteredDevice {
        name_lower: norm.clone(),
        dev_ptr: dev.addr(),
    });
    log_drv(format_args!(
        "[DRV] IoCreateDevice(\"{name_str}\", ext={device_ext_size}, type=0x{device_type:x}) -> 0x{:x}\n",
        dev.addr()
    ));
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_io_create_device_secure(
    driver: *mut DriverObject,
    device_ext_size: u32,
    device_name: *const UnicodeString,
    device_type: u32,
    device_chars: u32,
    exclusive: u8,
    _default_sddl: *const UnicodeString,
    _device_class_guid: *const u8,
    device_object_out: *mut *mut DeviceObject,
) -> u32 {
    ntos_io_create_device(
        driver,
        device_ext_size,
        device_name,
        device_type,
        device_chars,
        exclusive,
        device_object_out,
    )
}

pub(super) extern "win64" fn ntos_io_delete_device(device: *mut DeviceObject) {
    if device.is_null() {
        return;
    }
    let addr = device.addr();
    let mut guard = DRIVER_HOST.lock();
    guard.devices.retain(|d| d.dev_ptr != addr);
    free_mem(device.cast::<u8>());
}

pub(super) extern "win64" fn ntos_io_create_symbolic_link(
    symlink_name: *const UnicodeString,
    device_name: *const UnicodeString,
) -> u32 {
    let Some(link_str) = read_unicode_string(symlink_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    let target_str = read_unicode_string(device_name).unwrap_or_default();
    let target_norm = strip_device_prefix_lower(&target_str);
    let link_norm = strip_device_prefix_lower(&link_str);

    let dev_ptr = {
        let guard = DRIVER_HOST.lock();
        guard
            .devices
            .iter()
            .find(|d| d.name_lower == target_norm)
            .or_else(|| guard.devices.last())
            .map_or(0, |d| d.dev_ptr)
    };
    if dev_ptr == 0 {
        log_drv(format_args!(
            "[DRV] IoCreateSymbolicLink(\"{link_str}\" -> \"{target_str}\") -> NO DEVICE\n"
        ));
        return STATUS_UNSUCCESSFUL;
    }
    match bind_driver_socket(&link_norm) {
        Ok(listener_fd) => {
            crate::ipc::shared_sync::publish_shared_device(&link_norm);
            DRIVER_HOST.lock().symlinks.push(RegisteredSymlink {
                link_name: link_norm.clone(),
                dev_ptr,
                listener_fd,
            });
            log_drv(format_args!(
                "[DRV] IoCreateSymbolicLink(\"{link_str}\" -> \"{target_str}\") bound sock for \"{link_norm}\" dev=0x{dev_ptr:x}\n"
            ));
            STATUS_SUCCESS
        }
        Err(err) => {
            log_drv(format_args!(
                "[DRV] IoCreateSymbolicLink(\"{link_str}\") bind failed: {err:?}\n"
            ));
            STATUS_UNSUCCESSFUL
        }
    }
}

pub(super) extern "win64" fn ntos_io_delete_symbolic_link(symlink_name: *const UnicodeString) -> u32 {
    if let Some(link_str) = read_unicode_string(symlink_name) {
        let norm = strip_device_prefix_lower(&link_str);
        unlink_driver_socket(&norm);
        let mut guard = DRIVER_HOST.lock();
        guard.symlinks.retain(|s| {
            if s.link_name == norm {
                let _ = sys_close(s.listener_fd);
                false
            } else {
                true
            }
        });
    }
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_io_validate_device_io_control_access(_irp: *mut Irp, _access: u32) -> u32 {
    if TRACE_PS_COUNT.load(Ordering::Relaxed) < 16 {
        log_drv(format_args!("[DRV-TRACE] IoValidateDeviceIoControlAccess(access=0x{_access:x}) -> 0\n"));
    }
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_iof_complete_request(irp: *mut Irp, _priority_boost: u8) {
    if irp.is_null() {
        return;
    }
    // SAFETY: `irp` non-null readable.
    trace_ioctl_call("IofCompleteRequest", u64::from(unsafe { (*irp).io_status.status }));
    // SAFETY: `irp` non-null writable.
    unsafe {
        let loc_ptr = core::ptr::with_exposed_provenance_mut::<IoStackLocation>(
            usize::try_from((*irp).current_stack_location).unwrap_or(0),
        );
        if !loc_ptr.is_null() {
            let comp = (*loc_ptr).completion_routine;
            if comp != 0 {
                let dev_ptr = core::ptr::with_exposed_provenance_mut::<DeviceObject>(
                    usize::try_from((*loc_ptr).device_object).unwrap_or(0),
                );
                let ctx_ptr = core::ptr::with_exposed_provenance_mut::<u8>(
                    usize::try_from((*loc_ptr).context).unwrap_or(0),
                );
                let cb: extern "win64" fn(*mut DeviceObject, *mut Irp, *mut u8) -> u32 =
                    core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(comp).unwrap_or(0),
                    ));
                let _ = cb(dev_ptr, irp, ctx_ptr);
            }
        }
        (*irp).current_location = (*irp).current_location.saturating_add(1);
    }
}

pub(super) extern "win64" fn ntos_ke_query_time_increment() -> u32 {
    trace_ioctl_call("KeQueryTimeIncrement", 10_000);
    10_000 // 0x2710 (1ms dalam satuan 100ns, sama persis dengan Wine)
}

pub(super) extern "win64" fn ntos_ke_initialize_event(event: *mut KEvent, ev_type: u32, state: u8) {
    if event.is_null() {
        return;
    }
    log_drv(format_args!(
        "[DRV-TRACE] KeInitializeEvent(ev=0x{:x}, type={ev_type}, state={state})\n",
        event.addr()
    ));
    // SAFETY: `event` non-null writable `KEvent`.
    unsafe {
        guest_mem::write_opt(
            event,
            KEvent {
                header: types::DispatcherHeader {
                    r#type: u8::try_from(ev_type & 0xFF).unwrap_or(0),
                    absolute: 0,
                    size: 6,
                    inserted: 0,
                    signal_state: i32::from(state != 0),
                    wait_list_head: types::ListEntry { flink: 0, blink: 0 },
                },
            },
        );
    }
}

pub(super) extern "win64" fn ntos_io_create_notification_event(
    event_name: *const UnicodeString,
    event_handle_out: *mut u64,
) -> *mut KEvent {
    let name_str = read_unicode_string(event_name).unwrap_or_default();
    let mut wide = utf8_to_utf16le(&name_str);
    wide.push(0);
    let handle = crate::win32::kernel32::win64_create_event_w(
        core::ptr::null_mut(),
        1, // NotificationEvent = manual_reset
        1, // initial_state = TRUE (sama dengan Wine `NtCreateEvent(..., NotificationEvent, TRUE)`)
        if name_str.is_empty() {
            core::ptr::null()
        } else {
            wide.as_ptr()
        },
    );
    if handle == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `event_handle_out` dicek null oleh `guest_mem::write_out_u64`.
    unsafe { guest_mem::write_out_u64(event_handle_out, handle) };
    let kev = alloc_zeroed(core::mem::size_of::<KEvent>()).cast::<KEvent>();
    if kev.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `kev` baru dialokasi `size_of::<KEvent>()`.
    unsafe {
        guest_mem::write_opt(
            kev,
            KEvent {
                header: types::DispatcherHeader {
                    r#type: 0, // NotificationEvent
                    absolute: 0,
                    size: 6,
                    inserted: 0,
                    signal_state: 1,
                    wait_list_head: types::ListEntry {
                        flink: 0x4B45_5654, // tag penanda KEvent dengan handle Win32 di blink
                        blink: handle,
                    },
                },
            },
        );
    }
    log_drv(format_args!(
        "[DRV] IoCreateNotificationEvent(\"{name_str}\") -> kev=0x{:x} h=0x{handle:x}\n",
        kev.addr()
    ));
    kev
}

pub(super) extern "win64" fn ntos_ke_set_event(event: *mut KEvent, _increment: i32, _wait: u8) -> i32 {
    if event.is_null() {
        return 0;
    }
    if TRACE_IRP_COUNT.load(Ordering::Relaxed) < 8 {
        log_drv(format_args!("[DRV-TRACE] KeSetEvent(ev=0x{:x})\n", event.addr()));
    }
    // SAFETY: `event` non-null valid `KEvent`.
    unsafe {
        let sig_ptr = core::ptr::addr_of!((*event).header.signal_state).cast::<AtomicI32>();
        let prev = (*sig_ptr).swap(1, Ordering::AcqRel);
        let blink = (*event).header.wait_list_head.blink;
        if (*event).header.wait_list_head.flink == 0x4B45_5654 && blink != 0 {
            let _ = crate::win32::kernel32::win64_set_event(blink);
        }
        let _ = sys_futex_wake_shared(sig_ptr.cast::<AtomicU32>(), i32::MAX);
        prev
    }
}

pub(super) extern "win64" fn ntos_ke_clear_event(event: *mut KEvent) {
    if event.is_null() {
        return;
    }
    // SAFETY: `event` non-null valid `KEvent`.
    unsafe {
        let sig_ptr = core::ptr::addr_of!((*event).header.signal_state).cast::<AtomicI32>();
        (*sig_ptr).store(0, Ordering::Release);
        let blink = (*event).header.wait_list_head.blink;
        if (*event).header.wait_list_head.flink == 0x4B45_5654 && blink != 0 {
            let _ = crate::win32::kernel32::win64_reset_event(blink);
        }
    }
}

pub(super) extern "win64" fn ntos_ke_initialize_guarded_mutex(mutex: *mut KGuardedMutex) {
    if mutex.is_null() {
        return;
    }
    // SAFETY: `mutex` non-null writable 56 byte.
    unsafe {
        guest_mem::write_opt(
            mutex,
            KGuardedMutex {
                count: 1, // unlocked (FM_LOCK_BIT)
                _pad0: 0,
                owner: 0,
                contention: 0,
                _pad1: 0,
                event: KEvent::default(),
                old_irql: 0,
                _pad2: 0,
            },
        );
    }
}

static TRACE_MUTEX_COUNT: AtomicU32 = AtomicU32::new(0);

pub(super) extern "win64" fn ntos_ke_acquire_guarded_mutex(mutex: *mut KGuardedMutex) {
    if mutex.is_null() {
        return;
    }
    if TRACE_MUTEX_COUNT.fetch_add(1, Ordering::Relaxed) < 6 {
        log_drv(format_args!("[DRV-TRACE] KeAcquireGuardedMutex(0x{:x})\n", mutex.addr()));
    }
    // SAFETY: `mutex.count` adalah field `i32` 4-byte pada offset 0.
    let atom = unsafe { &*core::ptr::addr_of!((*mutex).count).cast::<AtomicU32>() };
    loop {
        if atom
            .compare_exchange(1, 0, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: Pemegang lock eksklusif menulis `owner`.
            unsafe { (*mutex).owner = u64::from(sys_gettid()) };
            return;
        }
        let _ = sys_futex_wait_cleartid(atom, 0, Some(5_000_000));
    }
}

pub(super) extern "win64" fn ntos_ke_try_to_acquire_guarded_mutex(mutex: *mut KGuardedMutex) -> u8 {
    if mutex.is_null() {
        return 0;
    }
    // SAFETY: `mutex.count` 4-byte di offset 0.
    let atom = unsafe { &*core::ptr::addr_of!((*mutex).count).cast::<AtomicU32>() };
    if atom
        .compare_exchange(1, 0, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        // SAFETY: Pemegang lock eksklusif menulis `owner`.
        unsafe { (*mutex).owner = u64::from(sys_gettid()) };
        1
    } else {
        0
    }
}

pub(super) extern "win64" fn ntos_ke_release_guarded_mutex(mutex: *mut KGuardedMutex) {
    if mutex.is_null() {
        return;
    }
    // SAFETY: Pemegang lock melepas `owner` lalu membuka futex.
    unsafe {
        (*mutex).owner = 0;
        let atom = &*core::ptr::addr_of!((*mutex).count).cast::<AtomicU32>();
        atom.store(1, Ordering::Release);
        let _ = sys_futex_wake_shared(atom, 1);
    }
}

static TRACE_DELAY_COUNT: AtomicU32 = AtomicU32::new(0);

pub(super) extern "win64" fn ntos_ke_delay_execution_thread(
    _wait_mode: i8,
    alertable: u8,
    interval: *const i64,
) -> u32 {
    if TRACE_DELAY_COUNT.fetch_add(1, Ordering::Relaxed) < 3 {
        // SAFETY: `interval` dicek null oleh `guest_mem::read_opt`.
        let iv = unsafe { guest_mem::read_opt(interval) }.unwrap_or(0);
        log_drv(format_args!(
            "[DRV-TRACE] KeDelayExecutionThread(tid={}, iv={iv})\n",
            sys_gettid()
        ));
    }
    crate::win32::ntdll::ntdll_nt_delay_execution(alertable, interval)
}

pub(super) extern "win64" fn ntos_ps_create_system_thread(
    thread_handle_out: *mut u64,
    _desired_access: u32,
    _obj_attrs: *const u8,
    _process_handle: u64,
    _client_id: *mut u8,
    start_routine: Option<crate::runtime::thread::GuestThreadStart>,
    start_context: *mut u8,
) -> u32 {
    let h = crate::win32::kernel32::win64_create_thread(
        core::ptr::null_mut(),
        0,
        start_routine,
        start_context,
        0,
        core::ptr::null_mut(),
    );
    if h == 0 {
        return STATUS_UNSUCCESSFUL;
    }
    // SAFETY: `thread_handle_out` dicek null oleh `guest_mem::write_out_u64`.
    unsafe { guest_mem::write_out_u64(thread_handle_out, h) };
    log_drv(format_args!("[DRV] PsCreateSystemThread() -> h=0x{h:x}\n"));
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_ps_terminate_system_thread(exit_status: u32) -> u32 {
    crate::win32::kernel32::win64_exit_thread(exit_status);
}

#[repr(C)]
struct KernelObjWrapper {
    magic: u64,
    win32_handle: u64,
    ref_count: AtomicU32,
}

const KERNEL_OBJ_MAGIC: u64 = 0x4B4F_424A_5752_4150;

pub(super) extern "win64" fn ntos_ob_reference_object_by_handle(
    handle: u64,
    _desired_access: u32,
    _object_type: *const u8,
    _access_mode: i8,
    object_out: *mut *mut u8,
    _handle_info: *mut u8,
) -> u32 {
    if object_out.is_null() || handle == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let raw = alloc_zeroed(core::mem::size_of::<KernelObjWrapper>());
    if raw.is_null() {
        return STATUS_NO_MEMORY;
    }
    // SAFETY: `raw` baru dialokasi `size_of::<KernelObjWrapper>()`.
    unsafe {
        guest_mem::write_opt(
            raw.cast::<KernelObjWrapper>(),
            KernelObjWrapper {
                magic: KERNEL_OBJ_MAGIC,
                win32_handle: handle,
                ref_count: AtomicU32::new(1),
            },
        );
        guest_mem::write_opt(object_out, raw);
    }
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntos_obf_reference_object(obj: *mut u8) {
    if !obj.is_null() {
        // SAFETY: Cek magic sebelum menyentuh `ref_count`.
        let w = obj.cast::<KernelObjWrapper>();
        // SAFETY: Kernel trap/driver emulation caller guarantees context and memory operand validity.
        unsafe {
            if (*w).magic == KERNEL_OBJ_MAGIC {
                (*w).ref_count.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

pub(super) extern "win64" fn ntos_obf_dereference_object(obj: *mut u8) {
    if !obj.is_null() {
        let w = obj.cast::<KernelObjWrapper>();
        // SAFETY: Hanya bebaskan bila objek adalah `KernelObjWrapper`.
        unsafe {
            if (*w).magic == KERNEL_OBJ_MAGIC && (*w).ref_count.fetch_sub(1, Ordering::AcqRel) == 1 {
                (*w).magic = 0;
                free_mem(obj);
            }
        }
    }
}

pub(super) extern "win64" fn ntos_ke_wait_for_single_object(
    object: *mut u8,
    _wait_reason: u32,
    _wait_mode: i8,
    _alertable: u8,
    timeout: *const i64,
) -> u32 {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let timeout_ms = if timeout.is_null() {
        u32::MAX
    } else {
        // SAFETY: `timeout` non-null readable 8 byte.
        let v = unsafe { guest_mem::read_opt(timeout) }.unwrap_or(0);
        if v == 0 {
            0
        } else if v < 0 {
            u32::try_from(v.unsigned_abs() / 10_000).unwrap_or(u32::MAX - 1)
        } else {
            1
        }
    };
    // Cek apakah wrapper handle (`ObReferenceObjectByHandle`)
    // SAFETY: Membaca header awal `object` yang non-null.
    let first_qword = unsafe { guest_mem::read_opt(object.cast::<u64>()) }.unwrap_or(0);
    if first_qword == KERNEL_OBJ_MAGIC {
        // SAFETY: Terverifikasi `KernelObjWrapper`.
        let h = unsafe { (*object.cast::<KernelObjWrapper>()).win32_handle };
        let rc = crate::win32::kernel32::win64_wait_for_single_object(h, timeout_ms);
        return match rc {
            0 => STATUS_SUCCESS,
            0x102 => 0x0000_0102,
            _ => STATUS_SUCCESS,
        };
    }
    // Cek apakah `KEvent`
    let kev = object.cast::<KEvent>();
    // SAFETY: `kev` menunjuk `KEvent` valid.
    unsafe {
        if (*kev).header.wait_list_head.flink == 0x4B45_5654 && (*kev).header.wait_list_head.blink != 0 {
            let rc = crate::win32::kernel32::win64_wait_for_single_object(
                (*kev).header.wait_list_head.blink,
                timeout_ms,
            );
            return match rc {
                0 => STATUS_SUCCESS,
                0x102 => 0x0000_0102,
                _ => STATUS_SUCCESS,
            };
        }
        let sig_ptr = core::ptr::addr_of!((*kev).header.signal_state).cast::<AtomicI32>();
        let deadline_ns = if timeout_ms == u32::MAX {
            None
        } else {
            Some(
                sys_clock_gettime_monotonic_ns()
                    .unwrap_or(0)
                    .saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000)),
            )
        };
        loop {
            if (*sig_ptr).load(Ordering::Acquire) != 0 {
                if (*kev).header.r#type == 1 {
                    // SynchronizationEvent -> auto reset
                    if (*sig_ptr)
                        .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return STATUS_SUCCESS;
                    }
                } else {
                    return STATUS_SUCCESS;
                }
            }
            let wait_ns = match deadline_ns {
                None => Some(50_000_000),
                Some(dl) => {
                    let now = sys_clock_gettime_monotonic_ns().unwrap_or(0);
                    if now >= dl {
                        return 0x0000_0102; // STATUS_TIMEOUT
                    }
                    Some(dl.saturating_sub(now))
                }
            };
            let _ = sys_futex_wait_cleartid(sig_ptr.cast::<AtomicU32>(), 0, wait_ns);
        }
    }
}

pub(super) extern "win64" fn ntos_ke_wait_for_multiple_objects(
    count: u32,
    objects: *const *mut u8,
    wait_type: u32,
    wait_reason: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: *const i64,
    _wait_blocks: *mut u8,
) -> u32 {
    if TRACE_IRP_COUNT.load(Ordering::Relaxed) < 8 {
        log_drv(format_args!(
            "[DRV-TRACE] KeWaitForMultipleObjects(count={count}, wait_type={wait_type})\n"
        ));
    }
    if count == 0 || objects.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let n = usize::try_from(count).unwrap_or(0).min(64);
    if n == 1 {
        // SAFETY: `objects` non-null readable 1 pointer.
        let obj = unsafe { guest_mem::read_opt(objects) }.unwrap_or(core::ptr::null_mut());
        return ntos_ke_wait_for_single_object(obj, wait_reason, wait_mode, alertable, timeout);
    }
    if wait_type == 0 {
        // WaitAll
        for i in 0..n {
            // SAFETY: `objects` berisi `n` pointer.
            let obj = unsafe { guest_mem::read_opt(objects.add(i)) }.unwrap_or(core::ptr::null_mut());
            let st = ntos_ke_wait_for_single_object(obj, wait_reason, wait_mode, alertable, timeout);
            if st != STATUS_SUCCESS {
                return st;
            }
        }
        return STATUS_SUCCESS;
    }
    // WaitAny: cek objek pertama yang siap atau tunggu objek ke-0.
    // SAFETY: `objects` berisi `n >= 2` pointer.
    let first = unsafe { guest_mem::read_opt(objects) }.unwrap_or(core::ptr::null_mut());
    ntos_ke_wait_for_single_object(first, wait_reason, wait_mode, alertable, timeout)
}

#[repr(C)]
pub(super) struct KThreadObject {
    pub(super) magic: u64,
    pub(super) tid: u32,
    pub(super) pid: u32,
    pub(super) process: *mut EProcessObject,
}

pub(super) const KTHREAD_MAGIC: u64 = 0x4B54_4852_4541_4431;
pub(super) static TRACE_PS_COUNT: AtomicU32 = AtomicU32::new(0);
pub(super) static TRACE_IRP_COUNT: AtomicU32 = AtomicU32::new(0);
pub(super) static IN_FIRST_IOCTL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(super) fn trace_ioctl_call(name: &str, ret: u64) {
    if IN_FIRST_IOCTL.load(Ordering::Acquire) {
        log_drv(format_args!("[DRV-IOCTL-CALL] {name} -> 0x{ret:x}\n"));
    }
}

