// Copyright (c) budicuy by dolphin developer 2026
//! Builtin kernel WDM mode pengguna (`ntoskrnl.exe`, `fltmgr.sys`, `hal.dll`, `ndis.sys`, `hidparse.sys`) untuk host driver `.sys`.

extern crate alloc;

pub mod instr_emu;
mod irp_dispatch;
pub mod types;
mod wdm_core;
mod wdm_ps_mm;

pub use irp_dispatch::{cleanup_driver_sockets, dispatch_driver_irp_for_device, snapshot_driver_listeners};
pub use wdm_ps_mm::ntos_unhandled_irp;
use wdm_core::*;
use wdm_ps_mm::*;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::module_table::{BuiltinModuleRegistry, BuiltinPriority};
use windows_runtime::core::nt_types::Handle;
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use crate::ipc::driver_ipc::{
    IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL, bind_driver_socket,
    unlink_driver_socket,
};
use crate::platform::syscall::{
    FileDescriptor, sys_clock_gettime_monotonic_ns, sys_close, sys_futex_wait_cleartid,
    sys_futex_wake_shared, sys_getpid, sys_gettid, sys_nanosleep, sys_write,
};
use crate::runtime::sync_primitives::FutexLock;
use crate::win32::kernel32::{StackWriter, win64_heap_alloc, win64_heap_free};

use types::{AnsiString, DeviceObject, DriverObject, FileObject, IoStackLocation, Irp, KEvent, KGuardedMutex, UnicodeString};

const STATUS_SUCCESS: u32 = 0;
const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC000_0010;
const STATUS_NO_MEMORY: u32 = 0xC000_0017;

struct RegisteredDevice {
    name_lower: String,
    dev_ptr: usize,
}

struct RegisteredSymlink {
    link_name: String,
    dev_ptr: usize,
    listener_fd: FileDescriptor,
}

struct DriverHostState {
    devices: Vec<RegisteredDevice>,
    symlinks: Vec<RegisteredSymlink>,
    file_objects: Vec<(u64, usize)>,
    eprocesses: Vec<(u32, usize)>,
}

impl DriverHostState {
    const fn new() -> Self {
        Self {
            devices: Vec::new(),
            symlinks: Vec::new(),
            file_objects: Vec::new(),
            eprocesses: Vec::new(),
        }
    }
}

const EPROCESS_MAGIC: u64 = 0x4550_524F_4345_5353;

#[repr(C)]
struct EProcessObject {
    magic: u64,
    pid: u32,
    ppid: u32,
    session_id: u32,
    _pad: u32,
    create_time_100ns: u64,
    image_name: [u8; 16],
}

fn current_effective_pid() -> u32 {
    let req = CURRENT_IRP_REQUESTOR_PID.load(Ordering::Acquire);
    if req != 0 { req } else { sys_getpid() }
}

fn current_effective_tid() -> u32 {
    let req = CURRENT_IRP_REQUESTOR_TID.load(Ordering::Acquire);
    if req != 0 {
        req
    } else {
        let fast = crate::runtime::thread::ThreadContext::fast_current_tid();
        if fast != 0 { fast } else { sys_gettid() }
    }
}

fn fill_eprocess_image_name(dst: &mut [u8; 16], name: &str) {
    *dst = [0u8; 16];
    let bytes = name.as_bytes();
    // Sesuai Windows `EPROCESS.ImageFileName[15]` dan Wine `char image_name[15]`: maks 14 byte + NUL.
    let n = bytes.len().min(14);
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n] = 0;
}

fn get_or_create_eprocess(pid: u32) -> *mut EProcessObject {
    let eff_pid = if pid == 0 { sys_getpid() } else { pid };
    {
        let guard = DRIVER_HOST.lock();
        if let Some(&(_, ptr_addr)) = guard.eprocesses.iter().find(|&&(p, _)| p == eff_pid) {
            return core::ptr::with_exposed_provenance_mut::<EProcessObject>(ptr_addr);
        }
    }
    let root = crate::ipc::namespace::active_ipc_root();
    let rec = crate::ipc::process_registry::lookup_live_process(&root, eff_pid);
    let (ppid, session_id, create_time_100ns, img_str) = if let Some(ref r) = rec {
        (r.ppid, r.session_id, r.creation_time_100ns, r.exe_basename_str())
    } else if eff_pid == 4 {
        (0, 0, 0, "System")
    } else {
        (0, 1, 0, "System")
    };
    let mut image_name = [0u8; 16];
    fill_eprocess_image_name(&mut image_name, img_str);
    let raw = alloc_zeroed(core::mem::size_of::<EProcessObject>()).cast::<EProcessObject>();
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `raw` baru dialokasi `size_of::<EProcessObject>()`.
    unsafe {
        raw.write(EProcessObject {
            magic: EPROCESS_MAGIC,
            pid: eff_pid,
            ppid,
            session_id,
            _pad: 0,
            create_time_100ns,
            image_name,
        });
    }
    let addr = raw.addr();
    let mut guard = DRIVER_HOST.lock();
    if let Some(&(_, existing)) = guard.eprocesses.iter().find(|&&(p, _)| p == eff_pid) {
        free_mem(raw.cast::<u8>());
        return core::ptr::with_exposed_provenance_mut::<EProcessObject>(existing);
    }
    guard.eprocesses.push((eff_pid, addr));
    let name_log = core::str::from_utf8(
        &image_name[..image_name.iter().position(|&b| b == 0).unwrap_or(15)],
    )
    .unwrap_or("?");
    log_drv(format_args!(
        "[DRV] EPROCESS created pid={eff_pid} ppid={ppid} image=\"{name_log}\"\n"
    ));
    raw
}

static DRIVER_HOST: FutexLock<DriverHostState> = FutexLock::new(DriverHostState::new());
static CURRENT_IRP_REQUESTOR_PID: AtomicU32 = AtomicU32::new(0);
static CURRENT_IRP_REQUESTOR_TID: AtomicU32 = AtomicU32::new(0);
static TRACE_DRV_ALL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static TRACE_DRV_LINES: AtomicU32 = AtomicU32::new(0);

/// set_driver_call_trace - Mengaktifkan atau menonaktifkan pelacakan penuh panggilan `ntoskrnl` di lab.
pub fn set_driver_call_trace(enabled: bool) {
    TRACE_DRV_ALL.store(enabled, Ordering::Release);
}

struct TraceWrapPool {
    base: usize,
    entries: Vec<(String, usize)>,
}

static TRACE_WRAPS: FutexLock<TraceWrapPool> = FutexLock::new(TraceWrapPool {
    base: 0,
    entries: Vec::new(),
});

extern "win64" fn ntos_trace_log_and_get_target(
    slot_idx: u32,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> usize {
    let idx = usize::try_from(slot_idx).unwrap_or(usize::MAX);
    let (name_opt, target) = {
        let guard = TRACE_WRAPS.lock();
        if let Some((name, tgt)) = guard.entries.get(idx) {
            let log_it = TRACE_DRV_ALL.load(Ordering::Acquire)
                && name != "KeDelayExecutionThread"
                && TRACE_DRV_LINES.fetch_add(1, Ordering::Relaxed) < 400;
            (if log_it { Some(name.clone()) } else { None }, *tgt)
        } else {
            (None, (ntos_fallback_stub as *const ()).addr())
        }
    };
    if let Some(name) = name_opt {
        let tid = sys_gettid();
        log_drv(format_args!(
            "[DRV-CALL] t={tid} {name}(0x{a1:x}, 0x{a2:x}, 0x{a3:x}, 0x{a4:x})\n"
        ));
    }
    target
}

#[unsafe(naked)]
unsafe extern "C" fn ntos_trace_trampoline_entry() {
    core::arch::naked_asm!(
        "push rcx",
        "push rdx",
        "push r8",
        "push r9",
        "sub rsp, 0x38",
        "mov [rsp + 0x20], r9",
        "mov r9, r8",
        "mov r8, rdx",
        "mov rdx, rcx",
        "mov ecx, r10d",
        "call {target}",
        "add rsp, 0x38",
        "pop r9",
        "pop r8",
        "pop rdx",
        "pop rcx",
        "jmp rax",
        target = sym ntos_trace_log_and_get_target,
    );
}

fn wrap_ntos_trace(name: &str, target: usize) -> usize {
    let mut guard = TRACE_WRAPS.lock();
    if let Some(pos) = guard.entries.iter().position(|(n, _)| n == name) {
        return guard.base + pos * STUB_SLOT_STRIDE;
    }
    if guard.base == 0 {
        let Some(len) = core::num::NonZeroUsize::new(MAX_NAMED_STUBS * STUB_SLOT_STRIDE) else {
            return target;
        };
        let Ok(ptr) = crate::platform::syscall::sys_mmap(
            None,
            len,
            crate::platform::syscall::PROT_READ
                | crate::platform::syscall::PROT_WRITE
                | crate::platform::syscall::PROT_EXEC,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            return target;
        };
        guard.base = ptr.as_ptr().addr();
    }
    let idx = guard.entries.len();
    if idx >= MAX_NAMED_STUBS {
        return target;
    }
    guard.entries.push((String::from(name), target));
    let slot_addr = guard.base + idx * STUB_SLOT_STRIDE;
    let entry_addr = (ntos_trace_trampoline_entry as *const ()).addr() as u64;
    let idx_u32 = u32::try_from(idx).unwrap_or(0);
    let mut code = [0xCCu8; STUB_SLOT_STRIDE];
    code[0] = 0x41;
    code[1] = 0xBA;
    code[2..6].copy_from_slice(&idx_u32.to_le_bytes());
    code[6] = 0x49;
    code[7] = 0xBB;
    code[8..16].copy_from_slice(&entry_addr.to_le_bytes());
    code[16] = 0x41;
    code[17] = 0xFF;
    code[18] = 0xE3;
    let dst = core::ptr::with_exposed_provenance_mut::<u8>(slot_addr);
    // SAFETY: `slot_addr` berada di halaman RWX hasil `sys_mmap`.
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), dst, STUB_SLOT_STRIDE) };
    slot_addr
}

// Tabel stub bernama (maks 8192 slot RWX) agar setiap simbol tak tertangani mencetak nama pastinya (sekali per simbol).
const MAX_NAMED_STUBS: usize = 8192;
const STUB_SLOT_STRIDE: usize = 32;

struct NamedStubPool {
    base: usize,
    entries: Vec<(String, bool)>,
}

static NAMED_STUBS: FutexLock<NamedStubPool> = FutexLock::new(NamedStubPool {
    base: 0,
    entries: Vec::new(),
});

extern "win64" fn ntos_named_stub_trampoline_target(slot_idx: u32) -> u32 {
    let idx = usize::try_from(slot_idx).unwrap_or(usize::MAX);
    let label_opt = {
        let mut guard = NAMED_STUBS.lock();
        if let Some(entry) = guard.entries.get_mut(idx) {
            if !entry.1 {
                entry.1 = true;
                Some(entry.0.clone())
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(label) = label_opt {
        log_drv(format_args!("[DIAG-STUB] {label}\n"));
    }
    STATUS_SUCCESS
}

#[unsafe(naked)]
unsafe extern "C" fn ntos_named_stub_entry() {
    // r10d berisi slot_idx dari stub 32-byte; panggil fungsi Rust dengan argumen di rcx (win64)
    // tanpa merusak stack alignment (rsp % 16 == 8 pada masuk fungsi).
    core::arch::naked_asm!(
        "sub rsp, 0x28",
        "mov ecx, r10d",
        "call {target}",
        "add rsp, 0x28",
        "ret",
        target = sym ntos_named_stub_trampoline_target,
    );
}

/// alloc_named_diag_stub - Mengalokasikan trampoline stub bernama unik untuk melacak pemanggilan stub pertama kali.
pub fn alloc_named_diag_stub(tag: &str, name: &str) -> usize {
    let mut full = String::with_capacity(tag.len() + 1 + name.len());
    full.push_str(tag);
    full.push('!');
    full.push_str(name);
    let mut guard = NAMED_STUBS.lock();
    if let Some(pos) = guard.entries.iter().position(|(n, _)| *n == full) {
        return guard.base + pos * STUB_SLOT_STRIDE;
    }
    if guard.base == 0 {
        let Some(len) = core::num::NonZeroUsize::new(MAX_NAMED_STUBS * STUB_SLOT_STRIDE) else {
            return (ntos_fallback_stub as *const ()).addr();
        };
        let Ok(ptr) = crate::platform::syscall::sys_mmap(
            None,
            len,
            crate::platform::syscall::PROT_READ
                | crate::platform::syscall::PROT_WRITE
                | crate::platform::syscall::PROT_EXEC,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            return (ntos_fallback_stub as *const ()).addr();
        };
        guard.base = ptr.as_ptr().addr();
    }
    let idx = guard.entries.len();
    if idx >= MAX_NAMED_STUBS {
        return (ntos_fallback_stub as *const ()).addr();
    }
    guard.entries.push((full, false));
    let slot_addr = guard.base + idx * STUB_SLOT_STRIDE;
    let target_addr = (ntos_named_stub_entry as *const ()).addr() as u64;
    let idx_u32 = u32::try_from(idx).unwrap_or(0);
    let mut code = [0xCCu8; STUB_SLOT_STRIDE];
    // 41 BA <idx:u32>          mov r10d, idx
    code[0] = 0x41;
    code[1] = 0xBA;
    code[2..6].copy_from_slice(&idx_u32.to_le_bytes());
    // 49 BB <target:u64>       mov r11, target
    code[6] = 0x49;
    code[7] = 0xBB;
    code[8..16].copy_from_slice(&target_addr.to_le_bytes());
    // 41 FF E3                 jmp r11
    code[16] = 0x41;
    code[17] = 0xFF;
    code[18] = 0xE3;
    let dst = core::ptr::with_exposed_provenance_mut::<u8>(slot_addr);
    // SAFETY: `slot_addr` berada di halaman RWX hasil `sys_mmap` ukuran `MAX_NAMED_STUBS * 32`.
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), dst, STUB_SLOT_STRIDE) };
    slot_addr
}

fn alloc_named_kernel_stub(name: &str) -> usize {
    alloc_named_diag_stub("ntoskrnl.exe", name)
}

// --- Data exports (`POBJECT_TYPE*`, `PsInitialSystemProcess`, `MmUserProbeAddress`, dll.) ---
#[repr(C, align(8))]
struct DummyKernelObject([u8; 256]);

static DUMMY_EVENT_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_SEMA_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_FILE_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_DEV_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_DRV_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_PROC_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_THREAD_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_JOB_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_TOKEN_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_SYS_PROC: DummyKernelObject = DummyKernelObject([0; 256]);
static DUMMY_SE_EXPORTS: [u8; 512] = [0; 512];

#[repr(transparent)]
struct SyncPtr(*const u8);
// SAFETY: Pointer menunjuk ke objek statis read-only yang hidup selama durasi proses.
unsafe impl Sync for SyncPtr {}

static EX_EVENT_OBJECT_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_EVENT_TYPE.0.as_ptr());
static EX_SEMAPHORE_OBJECT_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_SEMA_TYPE.0.as_ptr());
static IO_FILE_OBJECT_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_FILE_TYPE.0.as_ptr());
static IO_DEVICE_OBJECT_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_DEV_TYPE.0.as_ptr());
static IO_DRIVER_OBJECT_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_DRV_TYPE.0.as_ptr());
static PS_PROCESS_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_PROC_TYPE.0.as_ptr());
static PS_THREAD_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_THREAD_TYPE.0.as_ptr());
static PS_JOB_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_JOB_TYPE.0.as_ptr());
static SE_TOKEN_OBJECT_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_TOKEN_TYPE.0.as_ptr());
static DUMMY_SECTION_TYPE: DummyKernelObject = DummyKernelObject([0; 256]);
static MM_SECTION_OBJECT_TYPE_PTR: SyncPtr = SyncPtr(DUMMY_SECTION_TYPE.0.as_ptr());
static PS_INITIAL_SYSTEM_PROCESS_PTR: SyncPtr = SyncPtr(DUMMY_SYS_PROC.0.as_ptr());
static SE_EXPORTS_PTR: SyncPtr = SyncPtr(DUMMY_SE_EXPORTS.as_ptr());
static MM_USER_PROBE_ADDRESS: u64 = 0x0000_7FFF_FFFF_0000;
static KE_NUMBER_PROCESSORS: i8 = 8;
static HAL_DISPATCH_TABLE: [u64; 32] = [4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn log_drv(_args: core::fmt::Arguments<'_>) {}

fn alloc_zeroed(size: usize) -> *mut u8 {
    let sz = u64::try_from(size.max(1)).unwrap_or(1);
    win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 8, sz)
}

fn free_mem(ptr: *mut u8) {
    if !ptr.is_null() {
        // SAFETY: `ptr` berasal dari `alloc_zeroed` pada `PROCESS_HEAP_HANDLE`.
        let _ = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr) };
    }
}

fn read_unicode_string(us: *const UnicodeString) -> Option<String> {
    if us.is_null() {
        return None;
    }
    // SAFETY: Pemanggil menjamin `us` valid readable 16 byte.
    let val = unsafe { us.read_unaligned() };
    if val.buffer == 0 || val.length == 0 {
        return Some(String::new());
    }
    let units = usize::from(val.length) / 2;
    let ptr = core::ptr::with_exposed_provenance::<u16>(usize::try_from(val.buffer).ok()?);
    let mut wide = Vec::with_capacity(units);
    for i in 0..units {
        // SAFETY: `val.buffer` berisi minimal `units` elemen UTF-16LE.
        wide.push(unsafe { ptr.add(i).read_unaligned() });
    }
    let utf8 = utf16le_to_utf8(&wide);
    core::str::from_utf8(&utf8).ok().map(String::from)
}

fn strip_device_prefix_lower(raw: &str) -> String {
    let mut s = raw.to_ascii_lowercase();
    for pref in [
        r"\dosdevices\global\",
        r"\dosdevices\",
        r"\device\",
        r"\??\",
        r"\\.\",
    ] {
        if let Some(rest) = s.strip_prefix(pref) {
            s = String::from(rest);
            break;
        }
    }
    s
}


/// resolve_ntoskrnl_symbol - Menyelesaikan simbol `ntoskrnl.exe` (fungsi WDM & data export).
pub fn resolve_ntoskrnl_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return Some(VirtualAddress::new(u64::try_from((ntos_fallback_stub as *const ()).addr()).ok()?));
    };
    let addr: usize = match name {
        // Data exports (`POBJECT_TYPE*`, global variables) — jangan dibungkus trampoline!
        "ExEventObjectType" => return Some(VirtualAddress::new(core::ptr::from_ref(&EX_EVENT_OBJECT_TYPE_PTR).addr() as u64)),
        "ExSemaphoreObjectType" => return Some(VirtualAddress::new(core::ptr::from_ref(&EX_SEMAPHORE_OBJECT_TYPE_PTR).addr() as u64)),
        "IoFileObjectType" => return Some(VirtualAddress::new(core::ptr::from_ref(&IO_FILE_OBJECT_TYPE_PTR).addr() as u64)),
        "IoDeviceObjectType" => return Some(VirtualAddress::new(core::ptr::from_ref(&IO_DEVICE_OBJECT_TYPE_PTR).addr() as u64)),
        "IoDriverObjectType" => return Some(VirtualAddress::new(core::ptr::from_ref(&IO_DRIVER_OBJECT_TYPE_PTR).addr() as u64)),
        "PsProcessType" => return Some(VirtualAddress::new(core::ptr::from_ref(&PS_PROCESS_TYPE_PTR).addr() as u64)),
        "PsThreadType" => return Some(VirtualAddress::new(core::ptr::from_ref(&PS_THREAD_TYPE_PTR).addr() as u64)),
        "PsJobType" => return Some(VirtualAddress::new(core::ptr::from_ref(&PS_JOB_TYPE_PTR).addr() as u64)),
        "SeTokenObjectType" => return Some(VirtualAddress::new(core::ptr::from_ref(&SE_TOKEN_OBJECT_TYPE_PTR).addr() as u64)),
        "MmSectionObjectType" => return Some(VirtualAddress::new(core::ptr::from_ref(&MM_SECTION_OBJECT_TYPE_PTR).addr() as u64)),
        "PsInitialSystemProcess" => return Some(VirtualAddress::new(core::ptr::from_ref(&PS_INITIAL_SYSTEM_PROCESS_PTR).addr() as u64)),
        "SeExports" => return Some(VirtualAddress::new(core::ptr::from_ref(&SE_EXPORTS_PTR).addr() as u64)),
        "MmUserProbeAddress" => return Some(VirtualAddress::new(core::ptr::from_ref(&MM_USER_PROBE_ADDRESS).addr() as u64)),
        "KeNumberProcessors" => return Some(VirtualAddress::new(core::ptr::from_ref(&KE_NUMBER_PROCESSORS).addr() as u64)),
        "HalDispatchTable" => return Some(VirtualAddress::new(core::ptr::from_ref(&HAL_DISPATCH_TABLE).addr() as u64)),
        // Runtime WDM functions
        "RtlInitUnicodeString" => (ntos_rtl_init_unicode_string as *const ()).addr(),
        "RtlInitAnsiString" => (ntos_rtl_init_ansi_string as *const ()).addr(),
        "RtlUnicodeStringToAnsiString" => (ntos_rtl_unicode_string_to_ansi_string as *const ()).addr(),
        "RtlAnsiStringToUnicodeString" => (ntos_rtl_ansi_string_to_unicode_string as *const ()).addr(),
        "RtlFreeAnsiString" => (ntos_rtl_free_ansi_string as *const ()).addr(),
        "RtlFreeUnicodeString" => (ntos_rtl_free_unicode_string as *const ()).addr(),
        "RtlCompareUnicodeString" => (ntos_rtl_compare_unicode_string as *const ()).addr(),
        "RtlEqualUnicodeString" => (ntos_rtl_equal_unicode_string as *const ()).addr(),
        "RtlNtStatusToDosError" => (crate::win32::ntdll::ntdll_rtl_nt_status_to_dos_error as *const ()).addr(),
        "RtlGetVersion" => (crate::win32::ntdll::ntdll_rtl_get_version as *const ()).addr(),
        "RtlCompareMemory" => (ntos_rtl_compare_memory as *const ()).addr(),
        "RtlRandomEx" => (ntos_rtl_random_ex as *const ()).addr(),
        "MmGetSystemRoutineAddress" => (ntos_mm_get_system_routine_address as *const ()).addr(),
        "MmIsAddressValid" => (ntos_mm_is_address_valid as *const ()).addr(),
        "IoCreateDevice" => (ntos_io_create_device as *const ()).addr(),
        "IoCreateDeviceSecure" => (ntos_io_create_device_secure as *const ()).addr(),
        "IoDeleteDevice" => (ntos_io_delete_device as *const ()).addr(),
        "IoCreateSymbolicLink" => (ntos_io_create_symbolic_link as *const ()).addr(),
        "IoDeleteSymbolicLink" => (ntos_io_delete_symbolic_link as *const ()).addr(),
        "IoValidateDeviceIoControlAccess" => (ntos_io_validate_device_io_control_access as *const ()).addr(),
        "IofCompleteRequest" | "IoCompleteRequest" => (ntos_iof_complete_request as *const ()).addr(),
        "IoCreateNotificationEvent" => (ntos_io_create_notification_event as *const ()).addr(),
        "IoGetCurrentProcess" | "PsGetCurrentProcess" | "PsGetCurrentThreadProcess" => {
            (ntos_io_get_current_process as *const ()).addr()
        }
        "IoGetRequestorProcessId" => (ntos_io_get_requestor_process_id as *const ()).addr(),
        "IoIsWdmVersionAvailable" => (ntos_io_is_wdm_version_available as *const ()).addr(),
        "ExAcquireRundownProtection"
        | "ExAcquireResourceSharedLite"
        | "ExAcquireResourceExclusiveLite" => (ntos_return_true as *const ()).addr(),
        "ExReleaseRundownProtection"
        | "ExReleaseResourceLite"
        | "ExDeleteResourceLite"
        | "KeInitializeMutex"
        | "PsReleaseProcessExitSynchronization" => (ntos_noop_void as *const ()).addr(),
        "KeReleaseMutex" | "PsAcquireProcessExitSynchronization" => {
            (ntos_return_zero as *const ()).addr()
        }
        "KeQueryTimeIncrement" => (ntos_ke_query_time_increment as *const ()).addr(),
        "KeInitializeEvent" => (ntos_ke_initialize_event as *const ()).addr(),
        "KeSetEvent" => (ntos_ke_set_event as *const ()).addr(),
        "KeClearEvent" | "KeResetEvent" => (ntos_ke_clear_event as *const ()).addr(),
        "KeInitializeGuardedMutex" => (ntos_ke_initialize_guarded_mutex as *const ()).addr(),
        "KeAcquireGuardedMutex" | "KeAcquireGuardedMutexUnsafe" | "ExAcquireFastMutex" | "ExAcquireFastMutexUnsafe" => {
            (ntos_ke_acquire_guarded_mutex as *const ()).addr()
        }
        "KeTryToAcquireGuardedMutex" => (ntos_ke_try_to_acquire_guarded_mutex as *const ()).addr(),
        "KeReleaseGuardedMutex" | "KeReleaseGuardedMutexUnsafe" | "ExReleaseFastMutex" | "ExReleaseFastMutexUnsafe" => {
            (ntos_ke_release_guarded_mutex as *const ()).addr()
        }
        "KeAcquireSpinLockRaiseToDpc" => (ntos_ke_acquire_spin_lock_raise_to_dpc as *const ()).addr(),
        "KeReleaseSpinLock" => (ntos_ke_release_spin_lock as *const ()).addr(),
        "KeDelayExecutionThread" => (ntos_ke_delay_execution_thread as *const ()).addr(),
        "KeWaitForSingleObject" | "KeWaitForMutexObject" => {
            (ntos_ke_wait_for_single_object as *const ()).addr()
        }
        "KeWaitForMultipleObjects" => (ntos_ke_wait_for_multiple_objects as *const ()).addr(),
        "KeEnterCriticalRegion"
        | "KeLeaveCriticalRegion"
        | "ProbeForRead"
        | "ProbeForWrite"
        | "KeInitializeDpc"
        | "KeSetTargetProcessorDpc"
        | "KeInitializeTimer"
        | "KeInitializeTimerEx"
        | "KeFlushQueuedDpcs"
        | "KeGenericCallDpc"
        | "KeSignalCallDpcDone"
        | "KeSignalCallDpcSynchronize"
        | "InbvAcquireDisplayOwnership"
        | "InbvResetDisplay"
        | "MmUnmapIoSpace"
        | "MmUnsecureVirtualMemory"
        | "IoReleaseRemoveLockAndWaitEx" => (ntos_noop_void as *const ()).addr(),
        "KeRegisterBugCheckReasonCallback"
        | "KeDeregisterBugCheckReasonCallback"
        | "KdRefreshDebuggerNotPresent" => (ntos_return_true as *const ()).addr(),
        "ExGetPreviousMode" => (ntos_ex_get_previous_mode as *const ()).addr(),
        "KeAreAllApcsDisabled"
        | "KeAreApcsDisabled"
        | "KeGetCurrentProcessorNumberEx"
        | "DbgPrint"
        | "KeSetTimer"
        | "KeSetTimerEx"
        | "KeCancelTimer"
        | "PsSetCreateProcessNotifyRoutine"
        | "PsSetCreateProcessNotifyRoutineEx"
        | "PsSetLoadImageNotifyRoutine"
        | "PsRemoveLoadImageNotifyRoutine"
        | "PsSetCreateThreadNotifyRoutine"
        | "PsRemoveCreateThreadNotifyRoutine"
        | "PsIsSystemThread"
        | "PsIsThreadTerminating"
        | "PsSuspendProcess"
        | "PsResumeProcess"
        | "PsGetProcessWin32Process"
        | "PsGetProcessExitProcessCalled"
        | "PsReferenceProcessFilePointer"
        | "PsGetJobLock"
        | "PsGetCurrentThreadTeb"
        | "IoGetDeviceObjectPointer"
        | "ObQueryNameString"
        | "RtlTimeFieldsToTime"
        | "RtlWalkFrameChain" => (ntos_return_zero as *const ()).addr(),
        "ExSetTimerResolution" => (ntos_ex_set_timer_resolution as *const ()).addr(),
        "KeQueryActiveProcessorCountEx" => (ntos_ke_query_active_processor_count_ex as *const ()).addr(),
        "KeQueryActiveProcessors" => (ntos_ke_query_active_processors as *const ()).addr(),
        "PsCreateSystemThread" => (ntos_ps_create_system_thread as *const ()).addr(),
        "PsTerminateSystemThread" => (ntos_ps_terminate_system_thread as *const ()).addr(),
        "PsGetCurrentThread" => (ntos_ps_get_current_thread as *const ()).addr(),
        "PsGetCurrentThreadId" => (ntos_ps_get_current_thread_id as *const ()).addr(),
        "PsGetCurrentProcessId" | "PsGetCurrentThreadProcessId" => {
            (ntos_ps_get_current_process_id as *const ()).addr()
        }
        "PsGetProcessId" => (ntos_ps_get_process_id as *const ()).addr(),
        "PsGetProcessImageFileName" => (ntos_ps_get_process_image_file_name as *const ()).addr(),
        "PsLookupProcessByProcessId" => (ntos_ps_lookup_process_by_process_id as *const ()).addr(),
        "PsLookupThreadByThreadId" => (ntos_ps_lookup_thread_by_thread_id as *const ()).addr(),
        "PsGetThreadId" => (ntos_ps_get_thread_id as *const ()).addr(),
        "PsGetThreadProcessId" => (ntos_ps_get_thread_process_id as *const ()).addr(),
        "PsGetProcessInheritedFromUniqueProcessId" => {
            (ntos_ps_get_process_inherited_from_pid as *const ()).addr()
        }
        "PsGetProcessSessionId" => (ntos_ps_get_process_session_id as *const ()).addr(),
        "PsGetProcessCreateTimeQuadPart" => (ntos_ps_get_process_create_time as *const ()).addr(),
        "PsGetProcessExitStatus" => (ntos_ps_get_process_exit_status as *const ()).addr(),
        "PsGetProcessSectionBaseAddress" => (ntos_ps_get_process_section_base_address as *const ()).addr(),
        "PsReferencePrimaryToken" => (ntos_ps_reference_primary_token as *const ()).addr(),
        "PsGetProcessDebugPort" | "PsGetProcessWow64Process" | "PsGetProcessPeb" => {
            (ntos_return_zero as *const ()).addr()
        }
        "PsGetThreadProcess" | "IoThreadToProcess" => {
            (ntos_ps_get_thread_process as *const ()).addr()
        }
        "IoGetStackLimits" => (ntos_io_get_stack_limits as *const ()).addr(),
        "PsGetCurrentThreadStackBase" | "IoGetInitialStack" => {
            (ntos_ps_get_current_thread_stack_base as *const ()).addr()
        }
        "PsGetCurrentThreadStackLimit" => (ntos_ps_get_current_thread_stack_limit as *const ()).addr(),
        "MmGetPhysicalMemoryRanges" => (ntos_mm_get_physical_memory_ranges as *const ()).addr(),
        "MmGetPhysicalAddress" => (ntos_mm_get_physical_address as *const ()).addr(),
        "MmGetVirtualForPhysical" => (ntos_mm_get_virtual_for_physical as *const ()).addr(),
        "MmCopyMemory" => (ntos_mm_copy_memory as *const ()).addr(),
        "MmAllocateMappingAddress" => (ntos_mm_allocate_mapping_address as *const ()).addr(),
        "MmFreeMappingAddress" => (ntos_ex_free_pool as *const ()).addr(),
        "MmMapIoSpace" => (ntos_mm_get_virtual_for_physical as *const ()).addr(),
        "SeLocateProcessImageName" => (ntos_se_locate_process_image_name as *const ()).addr(),
        "ObOpenObjectByPointer" => (ntos_ob_open_object_by_pointer as *const ()).addr(),
        "ObGetObjectType" => (ntos_ob_get_object_type as *const ()).addr(),
        "ObReferenceObjectByName" => (ntos_ob_reference_object_by_name as *const ()).addr(),
        "RtlPcToFileHeader" => (ntos_rtl_pc_to_file_header as *const ()).addr(),
        "KeStackAttachProcess" | "KeUnstackDetachProcess" => (ntos_noop_void as *const ()).addr(),
        "PsGetVersion" => (ntos_ps_get_version as *const ()).addr(),
        "ObReferenceObjectByHandle" => (ntos_ob_reference_object_by_handle as *const ()).addr(),
        "ObfReferenceObject" => (ntos_obf_reference_object as *const ()).addr(),
        "ObfDereferenceObject" | "ObDereferenceObjectDeferDelete" => {
            (ntos_obf_dereference_object as *const ()).addr()
        }
        "ZwClose" | "NtClose" => (crate::win32::ntdll::ntdll_nt_close as *const ()).addr(),
        "ExAllocatePool" => (ntos_ex_allocate_pool as *const ()).addr(),
        "ExAllocatePoolWithTag" => (ntos_ex_allocate_pool_with_tag as *const ()).addr(),
        "ExFreePool" => (ntos_ex_free_pool as *const ()).addr(),
        "ExFreePoolWithTag" => (ntos_ex_free_pool_with_tag as *const ()).addr(),
        "__C_specific_handler" => (crate::win32::msvcrt::vcr_c_specific_handler as *const ()).addr(),
        // Forward remaining `Zw*` / CRT symbols when already implemented in ntdll / msvcrt
        other => {
            if (other.starts_with("Zw") || other.starts_with("Nt") || other.starts_with("Rtl"))
                && let Some(va) = crate::win32::ntdll::resolve_ntdll_symbol(SymbolLookup::Name(other))
            {
                let wrapped = wrap_ntos_trace(other, usize::try_from(va.as_u64()).unwrap_or(0));
                return Some(VirtualAddress::new(u64::try_from(wrapped).ok()?));
            }
            if let Some(va) = crate::win32::msvcrt::resolve_msvcrt_symbol(SymbolLookup::Name(other)) {
                let wrapped = wrap_ntos_trace(other, usize::try_from(va.as_u64()).unwrap_or(0));
                return Some(VirtualAddress::new(u64::try_from(wrapped).ok()?));
            }
            alloc_named_kernel_stub(other)
        }
    };
    let wrapped = if name == "__C_specific_handler" {
        addr
    } else {
        wrap_ntos_trace(name, addr)
    };
    Some(VirtualAddress::new(u64::try_from(wrapped).ok()?))
}

/// resolve_hal_symbol - Menyelesaikan simbol `hal.dll`.
pub fn resolve_hal_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return Some(VirtualAddress::new(u64::try_from((ntos_fallback_stub as *const ()).addr()).ok()?));
    };
    let addr: usize = match name {
        "KeQueryPerformanceCounter" => (hal_ke_query_performance_counter as *const ()).addr(),
        "KeStallExecutionProcessor" => (hal_ke_stall_execution_processor as *const ()).addr(),
        _ => (ntos_fallback_stub as *const ()).addr(),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// resolve_kernel_stub_symbol - Resolver fallback untuk `fltmgr.sys`, `ndis.sys`, `hidparse.sys`.
pub fn resolve_kernel_stub_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name(name) => alloc_named_kernel_stub(name),
        SymbolLookup::Ordinal(_) => (ntos_fallback_stub as *const ()).addr(),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// register_kernel_driver_builtins - Mendaftarkan modul kernel mode pengguna untuk proses `--driver-service`.
pub fn register_kernel_driver_builtins(builtins: &mut BuiltinModuleRegistry) {
    use crate::win32::handles::{
        BUILTIN_FLTMGR_HANDLE, BUILTIN_HAL_HANDLE, BUILTIN_HIDPARSE_HANDLE, BUILTIN_NDIS_HANDLE,
        BUILTIN_NTOSKRNL_HANDLE, pe64_module_handle_for,
    };
    for (name, slot, resolver) in [
        ("ntoskrnl.exe", BUILTIN_NTOSKRNL_HANDLE, resolve_ntoskrnl_symbol as fn(SymbolLookup<'_>) -> Option<VirtualAddress>),
        ("hal.dll", BUILTIN_HAL_HANDLE, resolve_hal_symbol),
        ("fltmgr.sys", BUILTIN_FLTMGR_HANDLE, resolve_kernel_stub_symbol),
        ("ndis.sys", BUILTIN_NDIS_HANDLE, resolve_kernel_stub_symbol),
        ("hidparse.sys", BUILTIN_HIDPARSE_HANDLE, resolve_kernel_stub_symbol),
    ] {
        builtins.register_with_priority(
            name,
            pe64_module_handle_for(slot),
            resolver,
            BuiltinPriority::OverrideDisk,
        );
    }
}

