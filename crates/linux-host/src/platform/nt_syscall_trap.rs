// Copyright (c) budicuy by dolphin developer 2026
//! Intersepsi universal instruksi `syscall` guest via `PR_SET_SYSCALL_USER_DISPATCH` (fallback `seccomp-bpf`).

use core::sync::atomic::{AtomicBool, Ordering};

use crate::HostError;
use crate::platform::crash_handler::signal_restorer;
use crate::platform::syscall::{
    Errno, FileDescriptor, PR_SYS_DISPATCH_OFF, PR_SYS_DISPATCH_ON, SA_ONSTACK,
    SA_RESTORER, SA_SIGINFO, SYSCALL_DISPATCH_FILTER_ALLOW, SYSCALL_DISPATCH_FILTER_BLOCK,
    SigAction, sys_prctl_syscall_user_dispatch, sys_rt_sigaction, sys_seccomp_set_filter,
    sys_write,
};
const SA_NODEFER: u64 = 0x4000_0000;
use crate::runtime::guest_va::GUEST_VA_MIN;
use crate::runtime::thread::ThreadContext;

const SIGSYS: i32 = 31;
const SYS_USER_DISPATCH_CODE: i32 = 2;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;

const PIE_EXCLUDE_OFF: u64 = 0x0000_5000_0000_0000;
const PIE_EXCLUDE_LEN: u64 = 0x0000_2FFF_FFFF_F000;
const STATIC_EXCLUDE_OFF: u64 = 0;
const STATIC_EXCLUDE_LEN: u64 = GUEST_VA_MIN;

const UCONTEXT_GREGS_OFFSET: usize = 40;
const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;

// Win10 22H2 (Build 19045) SSN constants wired in `dispatch_windows_nt_ssn`.
pub const SSN_NT_ACCESS_CHECK: u32 = 0x00;
pub const SSN_NT_WAIT_FOR_SINGLE_OBJECT: u32 = 0x04;
pub const SSN_NT_READ_FILE: u32 = 0x06;
pub const SSN_NT_DEVICE_IO_CONTROL_FILE: u32 = 0x07;
pub const SSN_NT_WRITE_FILE: u32 = 0x08;
pub const SSN_NT_SET_INFORMATION_THREAD: u32 = 0x0D;
pub const SSN_NT_SET_EVENT: u32 = 0x0E;
pub const SSN_NT_CLOSE: u32 = 0x0F;
pub const SSN_NT_QUERY_OBJECT: u32 = 0x10;
pub const SSN_NT_OPEN_KEY: u32 = 0x12;
pub const SSN_NT_QUERY_KEY: u32 = 0x16;
pub const SSN_NT_QUERY_VALUE_KEY: u32 = 0x17;
pub const SSN_NT_ALLOCATE_VIRTUAL_MEMORY: u32 = 0x18;
pub const SSN_NT_QUERY_INFORMATION_PROCESS: u32 = 0x19;
pub const SSN_NT_SET_INFORMATION_PROCESS: u32 = 0x1C;
pub const SSN_NT_CREATE_KEY: u32 = 0x1D;
pub const SSN_NT_FREE_VIRTUAL_MEMORY: u32 = 0x1E;
pub const SSN_NT_QUERY_VIRTUAL_MEMORY: u32 = 0x23;
pub const SSN_NT_QUERY_INFORMATION_THREAD: u32 = 0x25;
pub const SSN_NT_MAP_VIEW_OF_SECTION: u32 = 0x28;
pub const SSN_NT_UNMAP_VIEW_OF_SECTION: u32 = 0x2A;
pub const SSN_NT_ENUMERATE_KEY: u32 = 0x32;
pub const SSN_NT_OPEN_FILE: u32 = 0x33;
pub const SSN_NT_DELAY_EXECUTION: u32 = 0x34;
pub const SSN_NT_QUERY_SYSTEM_INFORMATION: u32 = 0x36;
pub const SSN_NT_OPEN_SECTION: u32 = 0x37;
pub const SSN_NT_WRITE_VIRTUAL_MEMORY: u32 = 0x3A;
pub const SSN_NT_QUERY_ATTRIBUTES_FILE: u32 = 0x3D;
pub const SSN_NT_CLEAR_EVENT: u32 = 0x3E;
pub const SSN_NT_READ_VIRTUAL_MEMORY: u32 = 0x3F;
pub const SSN_NT_CREATE_SECTION: u32 = 0x4A;
pub const SSN_NT_IS_PROCESS_IN_JOB: u32 = 0x4F;
pub const SSN_NT_PROTECT_VIRTUAL_MEMORY: u32 = 0x50;
pub const SSN_NT_QUERY_SECTION: u32 = 0x51;
pub const SSN_NT_TERMINATE_THREAD: u32 = 0x53;
pub const SSN_NT_CREATE_FILE: u32 = 0x55;
pub const SSN_NT_OPEN_DIRECTORY_OBJECT: u32 = 0x58;
pub const SSN_NT_SET_VALUE_KEY: u32 = 0x60;
pub const SSN_NT_ALLOCATE_VIRTUAL_MEMORY_EX: u32 = 0x6B;
pub const SSN_NT_DELETE_KEY: u32 = 0x8E;
pub const SSN_NT_OPEN_KEY_EX: u32 = 0xB0;
pub const SSN_NT_RAISE_HARD_ERROR: u32 = 0xD0;

static SIGSYS_HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);

fn host_exclude_region() -> (u64, u64) {
    let self_addr = u64::try_from((sigsys_handler as *const ()).addr()).unwrap_or(0);
    if self_addr >= PIE_EXCLUDE_OFF {
        (PIE_EXCLUDE_OFF, PIE_EXCLUDE_LEN)
    } else {
        (STATIC_EXCLUDE_OFF, STATIC_EXCLUDE_LEN)
    }
}

unsafe fn read_greg(ucontext: *const u8, index: usize) -> u64 {
    if ucontext.is_null() {
        return 0;
    }
    let off = UCONTEXT_GREGS_OFFSET + index * 8;
    // SAFETY: `ucontext` berasal dari kernel Linux x86-64 dengan array `gregs` di offset 40.
    unsafe { ucontext.add(off).cast::<u64>().read_unaligned() }
}

unsafe fn write_greg(ucontext: *mut u8, index: usize, value: u64) {
    if ucontext.is_null() {
        return;
    }
    let off = UCONTEXT_GREGS_OFFSET + index * 8;
    // SAFETY: `ucontext` writable dari frame sinyal kernel Linux x86-64.
    unsafe { ucontext.add(off).cast::<u64>().write_unaligned(value) };
}

fn low_u32(val: u64) -> u32 {
    u32::try_from(val & 0xFFFF_FFFF).unwrap_or(0)
}

unsafe fn read_stack_arg(rsp: u64, slot: usize) -> u64 {
    // Setelah `call` ke stub `ntdll` (`mov r10, rcx; mov eax, ssn; syscall`),
    // `[rsp + 0]` = return address stub, `[rsp + 8]` = arg5 (home space),
    // mengikuti konvensi x64 `[rsp + 0x28]` = arg5, `[rsp + 0x30]` = arg6, dst.
    let byte_off = 0x28usize.saturating_add(slot.saturating_mul(8));
    let addr = rsp.saturating_add(u64::try_from(byte_off).unwrap_or(0));
    let ptr = core::ptr::with_exposed_provenance::<u64>(usize::try_from(addr).unwrap_or(0));
    // SAFETY: Pemanggil hanya membaca slot argumen yang sesuai signature NT syscall aktif.
    unsafe { ptr.read_unaligned() }
}

fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = out.len().saturating_sub(*pos);
    let n = avail.min(src.len());
    out[*pos..*pos + n].copy_from_slice(&src[..n]);
    *pos += n;
}

fn push_hex_u64(out: &mut [u8], pos: &mut usize, val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut started = false;
    for shift in (0..64).step_by(4).rev() {
        let nib = usize::try_from((val >> shift) & 0xF).unwrap_or(0);
        if nib != 0 || started || shift == 0 {
            started = true;
            if *pos < out.len() {
                out[*pos] = HEX[nib];
                *pos += 1;
            }
        }
    }
}

fn log_unhandled_ssn(ssn: u32, rip: u64) {
    let mut buf = [0u8; 96];
    let mut pos = 0usize;
    push_bytes(&mut buf, &mut pos, b"[NT-SYSCALL-MISS] ssn=0x");
    push_hex_u64(&mut buf, &mut pos, u64::from(ssn));
    push_bytes(&mut buf, &mut pos, b" rip=0x");
    push_hex_u64(&mut buf, &mut pos, rip);
    push_bytes(&mut buf, &mut pos, b"\n");
    let _ = sys_write(FileDescriptor::STANDARD_ERROR, &buf[..pos]);
}

/// dispatch_windows_nt_ssn - Menyalurkan nomor layanan NT Win10 22H2 ke implementasi `ntdll` host.
fn dispatch_windows_nt_ssn(
    ssn: u32,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    rsp: u64,
    rip: u64,
) -> u64 {
    use crate::win32::ntdll;
    // SAFETY: Pembacaan slot stack hanya dilakukan untuk argumen ke-5+ sesuai kontrak syscall NT.
    let s5 = |idx: usize| unsafe { read_stack_arg(rsp, idx) };
    let status: u32 = match ssn {
        SSN_NT_CLOSE => ntdll::ntdll_nt_close(a1),
        SSN_NT_TERMINATE_THREAD => {
            if a1 == 0 || a1 == u64::MAX.wrapping_sub(1) {
                crate::win32::kernel32::win64_exit_thread(low_u32(a2));
            }
            0
        }
        0x00DE => 0,
        0x002C => crate::win32::kernel32::win64_exit_process(low_u32(a2)),
        SSN_NT_WAIT_FOR_SINGLE_OBJECT => ntdll::ntdll_nt_wait_for_single_object(
            a1,
            u8::try_from(a2 & 0xFF).unwrap_or(0),
            core::ptr::with_exposed_provenance::<i64>(usize::try_from(a3).unwrap_or(0)),
        ),
        SSN_NT_READ_FILE => ntdll::file_section::ntdll_nt_read_file(
            a1,
            a2,
            a3,
            a4,
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(s5(0)).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(s5(1)).unwrap_or(0)),
            low_u32(s5(2)),
            core::ptr::with_exposed_provenance::<i64>(usize::try_from(s5(3)).unwrap_or(0)),
            core::ptr::with_exposed_provenance::<u32>(usize::try_from(s5(4)).unwrap_or(0)),
        ),
        SSN_NT_WRITE_FILE => ntdll::file_section::ntdll_nt_write_file(
            a1,
            a2,
            a3,
            a4,
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(s5(0)).unwrap_or(0)),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(s5(1)).unwrap_or(0)),
            low_u32(s5(2)),
            core::ptr::with_exposed_provenance::<i64>(usize::try_from(s5(3)).unwrap_or(0)),
            core::ptr::with_exposed_provenance::<u32>(usize::try_from(s5(4)).unwrap_or(0)),
        ),
        SSN_NT_SET_EVENT => ntdll::ntdll_nt_set_event(
            a1,
            core::ptr::with_exposed_provenance_mut::<i32>(usize::try_from(a2).unwrap_or(0)),
        ),
        SSN_NT_CLEAR_EVENT => ntdll::ntdll_nt_clear_event(a1),
        SSN_NT_DEVICE_IO_CONTROL_FILE => ntdll::ntdll_nt_device_io_control_file(
            a1,
            a2,
            a3,
            a4,
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(s5(0)).unwrap_or(0)),
            low_u32(s5(1)),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(s5(2)).unwrap_or(0)),
            low_u32(s5(3)),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(s5(4)).unwrap_or(0)),
            low_u32(s5(5)),
        ),
        SSN_NT_IS_PROCESS_IN_JOB => 0x0000_0123, // STATUS_PROCESS_NOT_IN_JOB
        SSN_NT_OPEN_DIRECTORY_OBJECT => 0xC000_0034, // STATUS_OBJECT_NAME_NOT_FOUND
        SSN_NT_DELAY_EXECUTION => ntdll::ntdll_nt_delay_execution(
            u8::try_from(a1 & 0xFF).unwrap_or(0),
            core::ptr::with_exposed_provenance::<i64>(usize::try_from(a2).unwrap_or(0)),
        ),
        SSN_NT_QUERY_INFORMATION_THREAD => ntdll::ntdll_nt_query_information_thread(
            a1,
            low_u32(a2),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_SET_INFORMATION_THREAD => ntdll::ntdll_nt_set_information_thread(
            a1,
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
        ),
        SSN_NT_QUERY_SYSTEM_INFORMATION => ntdll::ntdll_nt_query_system_information(
            low_u32(a1),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a2).unwrap_or(0)),
            low_u32(a3),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(a4).unwrap_or(0)),
        ),
        SSN_NT_QUERY_OBJECT => ntdll::ntdll_nt_query_object(
            a1,
            low_u32(a2),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_QUERY_SECTION => ntdll::ntdll_nt_query_section(
            a1,
            low_u32(a2),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a3).unwrap_or(0)),
            usize::try_from(a4).unwrap_or(0),
            core::ptr::with_exposed_provenance_mut::<usize>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_CREATE_KEY => ntdll::ntdll_nt_create_key(
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a1).unwrap_or(0)),
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(s5(0)).unwrap_or(0)),
            low_u32(s5(1)),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(2)).unwrap_or(0)),
        ),
        SSN_NT_OPEN_KEY_EX => ntdll::ntdll_nt_open_key_ex(
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a1).unwrap_or(0)),
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
        ),
        SSN_NT_DELETE_KEY => ntdll::ntdll_nt_delete_key(a1),
        SSN_NT_QUERY_KEY => ntdll::ntdll_nt_query_key(
            a1,
            low_u32(a2),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_ENUMERATE_KEY => ntdll::ntdll_nt_enumerate_key(
            a1,
            low_u32(a2),
            low_u32(a3),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a4).unwrap_or(0)),
            low_u32(s5(0)),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(1)).unwrap_or(0)),
        ),
        SSN_NT_QUERY_VALUE_KEY => ntdll::ntdll_nt_query_value_key(
            a1,
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a2).unwrap_or(0)),
            low_u32(a3),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a4).unwrap_or(0)),
            low_u32(s5(0)),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(1)).unwrap_or(0)),
        ),
        SSN_NT_SET_VALUE_KEY => ntdll::ntdll_nt_set_value_key(
            a1,
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a2).unwrap_or(0)),
            low_u32(a3),
            low_u32(a4),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(s5(0)).unwrap_or(0)),
            low_u32(s5(1)),
        ),
        SSN_NT_QUERY_INFORMATION_PROCESS => ntdll::process_info::ntdll_nt_query_information_process_impl(
            a1,
            low_u32(a2),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_READ_VIRTUAL_MEMORY => ntdll::process_info::ntdll_nt_read_virtual_memory(
            a1,
            a2,
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a3).unwrap_or(0)),
            a4,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_WRITE_VIRTUAL_MEMORY => ntdll::process_info::ntdll_nt_write_virtual_memory(
            a1,
            a2,
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            a4,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_RAISE_HARD_ERROR => ntdll::process_info::ntdll_nt_raise_hard_error_impl(
            low_u32(a1),
            low_u32(a2),
            low_u32(a3),
            core::ptr::with_exposed_provenance::<u64>(usize::try_from(a4).unwrap_or(0)),
            low_u32(s5(0)),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(1)).unwrap_or(0)),
        ),
        SSN_NT_OPEN_KEY => ntdll::registry::ntdll_nt_open_key(
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a1).unwrap_or(0)),
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
        ),
        SSN_NT_OPEN_FILE => ntdll::file_section::ntdll_nt_open_file(
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a1).unwrap_or(0)),
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a4).unwrap_or(0)),
            low_u32(s5(0)),
            low_u32(s5(1)),
        ),
        SSN_NT_CREATE_FILE => ntdll::file_section::ntdll_nt_create_file(
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a1).unwrap_or(0)),
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a4).unwrap_or(0)),
            core::ptr::with_exposed_provenance::<u64>(usize::try_from(s5(0)).unwrap_or(0)),
            low_u32(s5(1)),
            low_u32(s5(2)),
            low_u32(s5(3)),
            low_u32(s5(4)),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(s5(5)).unwrap_or(0)),
            low_u32(s5(6)),
        ),
        SSN_NT_QUERY_ATTRIBUTES_FILE => ntdll::file_section::ntdll_nt_query_attributes_file(
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a1).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a2).unwrap_or(0)),
        ),
        SSN_NT_CREATE_SECTION => ntdll::file_section::ntdll_nt_create_section(
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a1).unwrap_or(0)),
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            core::ptr::with_exposed_provenance::<u64>(usize::try_from(a4).unwrap_or(0)),
            low_u32(s5(0)),
            low_u32(s5(1)),
            s5(2),
        ),
        SSN_NT_OPEN_SECTION => ntdll::file_section::ntdll_nt_open_section(
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a1).unwrap_or(0)),
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
        ),
        SSN_NT_MAP_VIEW_OF_SECTION => ntdll::file_section::ntdll_nt_map_view_of_section(
            a1,
            a2,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a3).unwrap_or(0)),
            a4,
            s5(0),
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(s5(1)).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(s5(2)).unwrap_or(0)),
            low_u32(s5(3)),
            low_u32(s5(4)),
            low_u32(s5(5)),
        ),
        SSN_NT_UNMAP_VIEW_OF_SECTION => ntdll::file_section::ntdll_nt_unmap_view_of_section(a1, a2),
        SSN_NT_ALLOCATE_VIRTUAL_MEMORY => ntdll::virtual_mem::ntdll_zw_allocate_virtual_memory(
            a1,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a2).unwrap_or(0)),
            a3,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a4).unwrap_or(0)),
            low_u32(s5(0)),
            low_u32(s5(1)),
        ),
        SSN_NT_FREE_VIRTUAL_MEMORY => ntdll::virtual_mem::ntdll_zw_free_virtual_memory(
            a1,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a2).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
        ),
        SSN_NT_ALLOCATE_VIRTUAL_MEMORY_EX => ntdll::virtual_mem::ntdll_zw_allocate_virtual_memory_ex(
            a1,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a2).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
            low_u32(s5(0)),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(s5(1)).unwrap_or(0)),
            low_u32(s5(2)),
        ),
        SSN_NT_QUERY_VIRTUAL_MEMORY => ntdll::file_section::ntdll_nt_query_virtual_memory_impl(
            a1,
            a2,
            low_u32(a3),
            core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(a4).unwrap_or(0)),
            s5(0),
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(s5(1)).unwrap_or(0)),
        ),
        SSN_NT_PROTECT_VIRTUAL_MEMORY => ntdll::zw_stubs::ntdll_zw_protect_virtual_memory(
            a1,
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a2).unwrap_or(0)),
            core::ptr::with_exposed_provenance_mut::<u64>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
            core::ptr::with_exposed_provenance_mut::<u32>(usize::try_from(s5(0)).unwrap_or(0)),
        ),
        SSN_NT_SET_INFORMATION_PROCESS => ntdll::zw_stubs::ntdll_zw_set_information_process(
            a1,
            low_u32(a2),
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(a3).unwrap_or(0)),
            low_u32(a4),
        ),
        SSN_NT_ACCESS_CHECK => 0,
        _ => {
            log_unhandled_ssn(ssn, rip);
            STATUS_NOT_IMPLEMENTED
        }
    };
    u64::from(status)
}

extern "C" fn sigsys_handler(sig: i32, siginfo: *const u8, ucontext: *mut u8) {
    if sig != SIGSYS || ucontext.is_null() {
        return;
    }
    let si_code = if siginfo.is_null() {
        0
    } else {
        // SAFETY: `siginfo_t.si_code` terletak di offset 8 (`i32`) pada Linux x86-64.
        unsafe { siginfo.add(8).cast::<i32>().read_unaligned() }
    };
    if si_code != SYS_USER_DISPATCH_CODE && si_code != 1 {
        return;
    }

    // Matikan selector SUD saat berada di handler Rust agar syscall host tidak memicu SIGSYS rekursif.
    // SAFETY: `current_thread_context` membaca `gs:[0x30]` secara lock-free.
    let ctx_opt = unsafe { ThreadContext::current_thread_context() };
    if let Some(ctx_ptr) = ctx_opt {
        // SAFETY: `ctx_ptr` eksklusif milik thread ini.
        unsafe { (*ctx_ptr).set_syscall_dispatch_selector(SYSCALL_DISPATCH_FILTER_ALLOW) };
    }

    // SAFETY: `ucontext` berasal dari kernel Linux x86-64.
    let (ssn, a1, a2, a3, a4, rsp, rip) = unsafe {
        (
            u32::try_from(read_greg(ucontext, REG_RAX) & 0xFFFF_FFFF).unwrap_or(0),
            read_greg(ucontext, REG_R10),
            read_greg(ucontext, REG_RDX),
            read_greg(ucontext, REG_R8),
            read_greg(ucontext, REG_R9),
            read_greg(ucontext, REG_RSP),
            read_greg(ucontext, REG_RIP),
        )
    };
    let ret = dispatch_windows_nt_ssn(ssn, a1, a2, a3, a4, rsp, rip);
    // SAFETY: Tulis hasil NTSTATUS kembali ke `RAX` guest.
    unsafe { write_greg(ucontext, REG_RAX, ret) };

    if let Some(ctx_ptr) = ctx_opt {
        // SAFETY: Pulihkan mode BLOCK sebelum `rt_sigreturn` kembali ke guest.
        unsafe { (*ctx_ptr).set_syscall_dispatch_selector(SYSCALL_DISPATCH_FILTER_BLOCK) };
    }
}

#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    pad: [u8; 6],
    filter: *const SockFilter,
}

fn install_seccomp_fallback() -> Result<(), HostError> {
    // Fallback untuk kernel < 5.11: trap instruksi `syscall` dari arena guest `[0x1_0000_0000, 0x5000_0000_0000)`.
    let filter = [
        SockFilter { code: 0x20, jt: 0, jf: 0, k: 12 }, // ld ip_hi (offset 12 pada seccomp_data)
        SockFilter { code: 0x35, jt: 0, jf: 2, k: 0x0000_0001 }, // jge 1
        SockFilter { code: 0x25, jt: 1, jf: 0, k: 0x0000_4FFF }, // jgt 0x4FFF -> allow
        SockFilter { code: 0x06, jt: 0, jf: 0, k: SECCOMP_RET_TRAP },
        SockFilter { code: 0x06, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW },
    ];
    let prog = SockFprog {
        len: u16::try_from(filter.len()).unwrap_or(0),
        pad: [0; 6],
        filter: filter.as_ptr(),
    };
    // SAFETY: `prog` dan `filter` hidup pada stack selama syscall `seccomp`.
    unsafe { sys_seccomp_set_filter(core::ptr::from_ref(&prog).cast::<u8>()) }
        .map_err(HostError::SyscallFailed)
}

/// ensure_sigsys_handler_installed - Memasang handler `SIGSYS` proses satu kali.
pub fn ensure_sigsys_handler_installed() -> Result<(), HostError> {
    if SIGSYS_HANDLER_INSTALLED.load(Ordering::Acquire) {
        return Ok(());
    }
    let action = SigAction {
        sa_handler: u64::try_from((sigsys_handler as *const ()).addr()).unwrap_or(0),
        sa_flags: SA_SIGINFO | SA_ONSTACK | SA_RESTORER | SA_NODEFER,
        sa_restorer: u64::try_from((signal_restorer as *const ()).addr()).unwrap_or(0),
        sa_mask: 0,
    };
    // SAFETY: `sigsys_handler` hanya mengakses state thread-local / runtime lock dan `signal_restorer` valid.
    unsafe { sys_rt_sigaction(SIGSYS, &action, core::ptr::null_mut()) }
        .map_err(HostError::SyscallFailed)?;
    SIGSYS_HANDLER_INSTALLED.store(true, Ordering::Release);
    Ok(())
}

/// install_nt_syscall_trap_for_current_thread - Memasang `PR_SET_SYSCALL_USER_DISPATCH` pada thread aktif.
///
/// # Parameters
/// - `selector_ptr`: Pointer ke byte selector per-thread di `HostTebPage`.
///
/// # Returns
/// `Ok(())` bila SUD (atau fallback `seccomp-bpf`) berhasil aktif.
///
/// # Safety
/// `selector_ptr` wajib tetap valid dan dialokasikan selama filter aktif pada thread ini.
pub unsafe fn install_nt_syscall_trap_for_current_thread(
    selector_ptr: *mut u8,
) -> Result<(), HostError> {
    if selector_ptr.is_null() {
        return Err(HostError::IoError("SUD selector pointer is null"));
    }
    ensure_sigsys_handler_installed()?;
    // Pastikan cache `FSGSBASE` sudah terdeteksi sebelum filter SUD aktif agar `sigsys_handler` bebas syscall deteksi.
    crate::runtime::thread::teb_peb::ensure_fsgsbase_initialized();
    // SAFETY: Pemanggil menjamin `selector_ptr` valid dan writable.
    unsafe { selector_ptr.write(SYSCALL_DISPATCH_FILTER_BLOCK) };
    let (exclude_off, exclude_len) = host_exclude_region();
    // SAFETY: `selector_ptr` tetap hidup pada `HostTebPage` selama thread guest berjalan.
    match unsafe {
        sys_prctl_syscall_user_dispatch(PR_SYS_DISPATCH_ON, exclude_off, exclude_len, selector_ptr)
    } {
        Ok(()) => Ok(()),
        Err(Errno::EINVAL) | Err(Errno(38)) => install_seccomp_fallback(),
        Err(err) => Err(HostError::SyscallFailed(err)),
    }
}

/// disable_nt_syscall_trap_for_current_thread - Menonaktifkan filter SUD pada thread aktif.
pub fn disable_nt_syscall_trap_for_current_thread() {
    // SAFETY: `PR_SYS_DISPATCH_OFF` mengabaikan `off`, `len`, dan `selector`.
    let _ = unsafe {
        sys_prctl_syscall_user_dispatch(PR_SYS_DISPATCH_OFF, 0, 0, core::ptr::null_mut())
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::num::NonZeroUsize;
    use crate::platform::syscall::{PROT_EXEC, PROT_READ, PROT_WRITE, sys_getpid, sys_mprotect, sys_munmap};
    use crate::runtime::guest_va::mmap_in_guest_arena;

    fn map_guest_syscall_stub(ssn: u32) -> (core::ptr::NonNull<u8>, NonZeroUsize) {
        let len = match NonZeroUsize::new(4096) {
            Some(l) => l,
            None => panic!("constant page"),
        };
        let ptr = match mmap_in_guest_arena(None, len, PROT_READ | PROT_WRITE, true) {
            Ok(p) => p,
            Err(err) => panic!("guest arena mmap failed: {err:?}"),
        };
        let ssn_le = ssn.to_le_bytes();
        // mov r10, rcx; mov eax, <ssn>; syscall; ret
        let code = [
            0x4C, 0x8B, 0xD1,
            0xB8, ssn_le[0], ssn_le[1], ssn_le[2], ssn_le[3],
            0x0F, 0x05,
            0xC3,
        ];
        // SAFETY: `ptr` baru dipetakan RW 4096 byte.
        unsafe {
            core::ptr::copy_nonoverlapping(code.as_ptr(), ptr.as_ptr(), code.len());
        }
        assert_eq!(sys_mprotect(ptr, len, PROT_READ | PROT_EXEC), Ok(()));
        (ptr, len)
    }

    #[test]
    fn nt_syscall_trap_intercepts_direct_syscall_from_guest_va_buffer_and_allows_host_syscalls() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext alloc failed: {err:?}"),
        };
        let ctx_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(ctx_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        let _ = crate::platform::crash_handler::install_current_thread_sigaltstack();

        let (stub_ptr, stub_len) = map_guest_syscall_stub(SSN_NT_DELAY_EXECUTION);
        let selector = ctx.syscall_dispatch_selector_ptr();
        // SAFETY: `selector` milik `ctx` yang hidup selama test berlangsung.
        assert_eq!(unsafe { install_nt_syscall_trap_for_current_thread(selector) }, Ok(()));

        // SAFETY: `stub_ptr` berisi fungsi RX valid `extern "win64" fn(u8, *const i64) -> u32`.
        let f: extern "win64" fn(u8, *const i64) -> u32 =
            unsafe { core::mem::transmute(stub_ptr.as_ptr()) };
        let zero_interval: i64 = 0;
        let status = f(0, core::ptr::from_ref(&zero_interval));
        let pid_after = sys_getpid();

        disable_nt_syscall_trap_for_current_thread();
        ctx.clear_host_context_ptr();
        ctx.reset_gs();
        let _ = sys_munmap(stub_ptr, stub_len);

        assert_eq!(status, 0);
        assert!(pid_after > 0);
    }

    #[test]
    fn nt_syscall_trap_unhandled_ssn_returns_status_not_implemented() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext alloc failed: {err:?}"),
        };
        let ctx_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(ctx_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        let _ = crate::platform::crash_handler::install_current_thread_sigaltstack();

        let (stub_ptr, stub_len) = map_guest_syscall_stub(0x1FFF);
        let selector = ctx.syscall_dispatch_selector_ptr();
        // SAFETY: `selector` milik `ctx` yang hidup selama test berlangsung.
        assert_eq!(unsafe { install_nt_syscall_trap_for_current_thread(selector) }, Ok(()));

        // SAFETY: `stub_ptr` berisi fungsi RX valid `extern "win64" fn() -> u32`.
        let f: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(stub_ptr.as_ptr()) };
        let status = f();

        disable_nt_syscall_trap_for_current_thread();
        ctx.clear_host_context_ptr();
        ctx.reset_gs();
        let _ = sys_munmap(stub_ptr, stub_len);

        assert_eq!(status, STATUS_NOT_IMPLEMENTED);
    }

    #[test]
    fn nt_syscall_trap_low_u32_masks_upper_bits_and_preserves_ioctl() {
        assert_eq!(low_u32(0xFFFF_FFFF_8100_4000), 0x8100_4000);
        assert_eq!(low_u32(0x0000_7F12_0000_0020), 0x0000_0020);
        assert_eq!(low_u32(0), 0);
    }
}
