// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen listener socket driver dan dispatch `IRP`/`IO_STACK_LOCATION` ke `MajorFunction`.

use super::*;
use super::wdm_core::{IN_FIRST_IOCTL, TRACE_IRP_COUNT};

/// snapshot_driver_listeners - Mengambil daftar `(listener_fd, dev_ptr)` yang telah dibuat via `IoCreateSymbolicLink`.
pub fn snapshot_driver_listeners() -> Vec<(FileDescriptor, usize)> {
    DRIVER_HOST
        .lock()
        .symlinks
        .iter()
        .map(|s| (s.listener_fd, s.dev_ptr))
        .collect()
}

/// cleanup_driver_sockets - Menutup seluruh listener socket & membersihkan berkas socket driver.
pub fn cleanup_driver_sockets() {
    let mut guard = DRIVER_HOST.lock();
    for s in guard.symlinks.drain(..) {
        let _ = sys_close(s.listener_fd);
        unlink_driver_socket(&s.link_name);
    }
}

fn get_or_create_file_object(file_key: u64, dev_ptr: usize) -> usize {
    let mut guard = DRIVER_HOST.lock();
    if let Some(&(_, fptr)) = guard.file_objects.iter().find(|&&(k, _)| k == file_key) {
        return fptr;
    }
    let raw = alloc_zeroed(core::mem::size_of::<FileObject>());
    if raw.is_null() {
        return 0;
    }
    // SAFETY: `raw` baru dialokasi `size_of::<FileObject>()`.
    unsafe {
        raw.cast::<FileObject>().write(FileObject {
            device_object: u64::try_from(dev_ptr).unwrap_or(0),
            ..FileObject::default()
        });
    }
    let addr = raw.addr();
    guard.file_objects.push((file_key, addr));
    addr
}

fn remove_file_object(file_key: u64) -> Option<usize> {
    let mut guard = DRIVER_HOST.lock();
    guard
        .file_objects
        .iter()
        .position(|&(k, _)| k == file_key)
        .map(|idx| guard.file_objects.swap_remove(idx).1)
}

/// dispatch_driver_irp_for_device - Menyusun `IRP` + `IO_STACK_LOCATION` WDM dan memanggil `MajorFunction[major_fn]`.
pub fn dispatch_driver_irp_for_device(
    driver: &DriverObject,
    dev_ptr: usize,
    major_fn: u32,
    ioctl_code: u32,
    file_key: u64,
    client_tid: u32,
    in_data: &[u8],
    out_len: u32,
) -> (u32, u64, Vec<u8>) {
    let mj_idx = usize::try_from(major_fn).unwrap_or(usize::MAX);
    if mj_idx >= driver.major_function.len() {
        return (STATUS_INVALID_DEVICE_REQUEST, 0, Vec::new());
    }
    let dispatch_addr = driver.major_function[mj_idx];
    if dispatch_addr == 0 {
        let default_status = match major_fn {
            IRP_MJ_CREATE | IRP_MJ_CLOSE | IRP_MJ_CLEANUP => STATUS_SUCCESS,
            _ => STATUS_INVALID_DEVICE_REQUEST,
        };
        if major_fn == IRP_MJ_CLOSE
            && let Some(fptr) = remove_file_object(file_key)
        {
            free_mem(core::ptr::with_exposed_provenance_mut::<u8>(fptr));
        }
        return (default_status, 0, Vec::new());
    }

    let file_obj_addr = get_or_create_file_object(file_key, dev_ptr);
    let in_len = in_data.len();
    let out_sz = usize::try_from(out_len).unwrap_or(0);
    let method = ioctl_code & 3;

    let (sys_buf, user_buf, type3_buf) = if major_fn == IRP_MJ_DEVICE_CONTROL {
        if method == 0 {
            // METHOD_BUFFERED: satu buffer bersama ukuran max(in_len, out_sz)
            let buf_sz = in_len.max(out_sz).max(16);
            let p = alloc_zeroed(buf_sz);
            if !p.is_null() && in_len > 0 {
                // SAFETY: `p` berukuran `buf_sz >= in_len`.
                unsafe { core::ptr::copy_nonoverlapping(in_data.as_ptr(), p, in_len) };
            }
            (p, p, core::ptr::null_mut())
        } else {
            let ib = if in_len > 0 {
                let p = alloc_zeroed(in_len);
                if !p.is_null() {
                    // SAFETY: `p` berukuran `in_len`.
                    unsafe { core::ptr::copy_nonoverlapping(in_data.as_ptr(), p, in_len) };
                }
                p
            } else {
                core::ptr::null_mut()
            };
            let ob = if out_sz > 0 {
                alloc_zeroed(out_sz)
            } else {
                core::ptr::null_mut()
            };
            (ib, ob, ib)
        }
    } else {
        (core::ptr::null_mut(), core::ptr::null_mut(), core::ptr::null_mut())
    };

    let irp_total_sz = core::mem::size_of::<Irp>() + core::mem::size_of::<IoStackLocation>();
    let irp_raw = alloc_zeroed(irp_total_sz);
    if irp_raw.is_null() {
        return (STATUS_NO_MEMORY, 0, Vec::new());
    }
    let irp_ptr = irp_raw.cast::<Irp>();
    // SAFETY: `irp_raw` berukuran `size_of::<Irp>() + size_of::<IoStackLocation>()` (280 byte).
    let stack0_ptr = unsafe { irp_raw.add(core::mem::size_of::<Irp>()).cast::<IoStackLocation>() };
    let req_pid = u32::try_from((file_key >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    let prev_pid = CURRENT_IRP_REQUESTOR_PID.swap(req_pid, Ordering::AcqRel);
    let prev_tid = CURRENT_IRP_REQUESTOR_TID.swap(client_tid, Ordering::AcqRel);
    let ep_cur = get_or_create_eprocess(if req_pid != 0 { req_pid } else { sys_getpid() });
    let mut kthread = KThreadObject {
        magic: KTHREAD_MAGIC,
        tid: current_effective_tid(),
        pid: if req_pid != 0 { req_pid } else { sys_getpid() },
        process: ep_cur,
    };
    let tle_addr = u64::try_from(irp_raw.addr().saturating_add(0x20)).unwrap_or(0);
    // SAFETY: `irp_ptr` dan `stack0_ptr` adalah alokasi heap eksklusif 280 byte (selaras Wine `IoAllocateIrp(1, 0)`).
    unsafe {
        stack0_ptr.write(IoStackLocation {
            major_function: u8::try_from(major_fn & 0xFF).unwrap_or(0),
            minor_function: 0,
            flags: 0,
            control: 0,
            _pad0: 0,
            output_buffer_length: out_len,
            _pad1: 0,
            input_buffer_length: u32::try_from(in_len).unwrap_or(0),
            _pad2: 0,
            io_control_code: ioctl_code,
            _pad3: 0,
            type3_input_buffer: u64::try_from(type3_buf.addr()).unwrap_or(0),
            device_object: u64::try_from(dev_ptr).unwrap_or(0),
            file_object: u64::try_from(file_obj_addr).unwrap_or(0),
            completion_routine: 0,
            context: 0,
        });
        irp_ptr.write(Irp {
            size: u16::try_from(irp_total_sz).unwrap_or(280),
            flags: if major_fn == IRP_MJ_DEVICE_CONTROL && method == 0 {
                0x20 // IRP_DEALLOCATE_BUFFER (selaras Wine `dispatch_ioctl`)
            } else if major_fn == IRP_MJ_CREATE {
                0x80 // IRP_CREATE_OPERATION
            } else if major_fn == IRP_MJ_CLOSE {
                0x400 // IRP_CLOSE_OPERATION
            } else {
                0
            },
            system_buffer: u64::try_from(sys_buf.addr()).unwrap_or(0),
            thread_list_entry: types::ListEntry {
                flink: tle_addr,
                blink: tle_addr,
            },
            user_buffer: u64::try_from(user_buf.addr()).unwrap_or(0),
            requestor_mode: 1,
            stack_count: 1,
            current_location: 1,
            tail_thread: u64::try_from(core::ptr::from_mut(&mut kthread).addr()).unwrap_or(0),
            current_stack_location: u64::try_from(stack0_ptr.addr()).unwrap_or(0),
            original_file_object: u64::try_from(file_obj_addr).unwrap_or(0),
            ..Irp::default()
        });
    }

    let dev_obj_ptr = core::ptr::with_exposed_provenance_mut::<DeviceObject>(dev_ptr);
    // SAFETY: `dispatch_addr` adalah `MajorFunction[mj_idx]` valid di image `.sys` guest.
    let dispatch_fn: extern "win64" fn(*mut DeviceObject, *mut Irp) -> u32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(dispatch_addr).unwrap_or(0),
        ))
    };
    static SEEN_FIRST_IOCTL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let is_first_ioctl = major_fn == IRP_MJ_DEVICE_CONTROL
        && !SEEN_FIRST_IOCTL.swap(true, Ordering::AcqRel);
    if is_first_ioctl {
        let mut dump = StackWriter::new();
        let _ = write!(dump, "[DRV-IN588] len={in_len}:");
        for i in 0..(in_len / 4).min(147) {
            if i % 8 == 0 {
                let _ = write!(dump, "\n  +{:03x}:", i * 4);
            }
            let off = i * 4;
            let v = u32::from_le_bytes([in_data[off], in_data[off + 1], in_data[off + 2], in_data[off + 3]]);
            let _ = write!(dump, " {v:08x}");
            if dump.as_bytes().len() > 1400 {
                let _ = sys_write(FileDescriptor::STANDARD_ERROR, dump.as_bytes());
                dump = StackWriter::new();
            }
        }
        let _ = writeln!(dump);
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, dump.as_bytes());
        IN_FIRST_IOCTL.store(true, Ordering::Release);
    }
    if !dev_obj_ptr.is_null() {
        // SAFETY: `dev_obj_ptr` adalah `DeviceObject` valid milik driver ini.
        unsafe { (*dev_obj_ptr).current_irp = u64::try_from(irp_ptr.addr()).unwrap_or(0) };
    }
    let ret_status = dispatch_fn(dev_obj_ptr, irp_ptr);
    if !dev_obj_ptr.is_null() {
        // SAFETY: `dev_obj_ptr` adalah `DeviceObject` valid milik driver ini.
        unsafe { (*dev_obj_ptr).current_irp = 0 };
    }
    if is_first_ioctl {
        IN_FIRST_IOCTL.store(false, Ordering::Release);
    }
    CURRENT_IRP_REQUESTOR_TID.store(prev_tid, Ordering::Release);
    CURRENT_IRP_REQUESTOR_PID.store(prev_pid, Ordering::Release);
    // SAFETY: `irp_ptr` masih valid hingga `free_mem(irp_raw)` di akhir fungsi.
    let (iosb_status, info) = unsafe { ((*irp_ptr).io_status.status, (*irp_ptr).io_status.information) };
    let final_status = if iosb_status != 0 {
        iosb_status
    } else {
        ret_status
    };
    if TRACE_IRP_COUNT.fetch_add(1, Ordering::Relaxed) < 12 {
        let mut w = [0u32; 4];
        for (i, slot) in w.iter_mut().enumerate() {
            if let Some(chunk) = in_data.get(i * 4..i * 4 + 4) {
                *slot = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
        }
        log_drv(format_args!(
            "[DRV-IRP] mj={major_fn} ioctl=0x{ioctl_code:08X} fk=0x{file_key:x} pid={req_pid} in={in_len} out={out_len} w0..3=[0x{:x},0x{:x},0x{:x},0x{:x}] -> ret=0x{ret_status:08X} iosb=0x{iosb_status:08X} info={info}\n",
            w[0], w[1], w[2], w[3]
        ));
    }
    free_mem(irp_raw);

    let mut out_bytes = Vec::new();
    if major_fn == IRP_MJ_DEVICE_CONTROL && out_sz > 0 && !user_buf.is_null() {
        let copy_len = if method == 0 {
            if (final_status as i32) >= 0 {
                usize::try_from(info).unwrap_or(0).min(out_sz)
            } else {
                0
            }
        } else {
            out_sz
        };
        if copy_len > 0 {
            out_bytes = vec![0u8; copy_len];
            // SAFETY: `user_buf` valid sepanjang minimal `out_sz >= copy_len`.
            unsafe { core::ptr::copy_nonoverlapping(user_buf, out_bytes.as_mut_ptr(), copy_len) };
        }
    }

    if !sys_buf.is_null() {
        free_mem(sys_buf);
    }
    if !user_buf.is_null() && user_buf != sys_buf {
        free_mem(user_buf);
    }
    if major_fn == IRP_MJ_CLOSE
        && let Some(fptr) = remove_file_object(file_key)
    {
        free_mem(core::ptr::with_exposed_provenance_mut::<u8>(fptr));
    }

    (final_status, info, out_bytes)
}
