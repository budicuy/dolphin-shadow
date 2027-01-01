// Copyright (c) budicuy by dolphin developer 2026
//! Layout ABI `TEB`/`PEB`/`PEB_LDR_DATA`, deteksi `FSGSBASE`, serta tipe internal slot TLS/FLS.

use core::arch::asm;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, Ordering};

use super::context::ThreadContext;
use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_arch_prctl_get_gs, sys_close, sys_openat, sys_read,
};

pub(super) const AT_HWCAP2: u64 = 26;
pub(super) const HWCAP2_FSGSBASE: u64 = 1 << 1;
pub(super) static FSGSBASE_STATE: AtomicU8 = AtomicU8::new(0);

/// ensure_fsgsbase_initialized - Menginisialisasi cache dukungan `FSGSBASE` di luar handler `SIGSYS`.
pub(crate) fn ensure_fsgsbase_initialized() {
    if FSGSBASE_STATE.load(Ordering::Acquire) == 0 {
        let state = detect_fsgsbase_support();
        FSGSBASE_STATE.store(state, Ordering::Release);
    }
}

pub(super) fn detect_fsgsbase_support() -> u8 {
    let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        b"/proc/self/auxv\0",
        O_RDONLY | O_CLOEXEC,
        0,
    ) else {
        return 1;
    };
    let mut supported = false;
    let mut buf = [0u8; 512];
    let mut carry = [0u8; 16];
    let mut carry_len = 0usize;
    while let Ok(n) = sys_read(fd, &mut buf) {
        if n == 0 {
            break;
        }
        let mut idx = 0usize;
        if carry_len > 0 {
            let need = 16usize.saturating_sub(carry_len).min(n);
            carry[carry_len..carry_len + need].copy_from_slice(&buf[..need]);
            carry_len += need;
            idx = need;
            if carry_len == 16 {
                let k = u64::from_le_bytes([
                    carry[0], carry[1], carry[2], carry[3], carry[4], carry[5], carry[6], carry[7],
                ]);
                let v = u64::from_le_bytes([
                    carry[8], carry[9], carry[10], carry[11], carry[12], carry[13], carry[14],
                    carry[15],
                ]);
                if k == AT_HWCAP2 && (v & HWCAP2_FSGSBASE) != 0 {
                    supported = true;
                    break;
                }
                carry_len = 0;
            }
        }
        while idx + 16 <= n {
            let k = u64::from_le_bytes([
                buf[idx],
                buf[idx + 1],
                buf[idx + 2],
                buf[idx + 3],
                buf[idx + 4],
                buf[idx + 5],
                buf[idx + 6],
                buf[idx + 7],
            ]);
            let v = u64::from_le_bytes([
                buf[idx + 8],
                buf[idx + 9],
                buf[idx + 10],
                buf[idx + 11],
                buf[idx + 12],
                buf[idx + 13],
                buf[idx + 14],
                buf[idx + 15],
            ]);
            if k == 0 {
                break;
            }
            if k == AT_HWCAP2 && (v & HWCAP2_FSGSBASE) != 0 {
                supported = true;
                break;
            }
            idx += 16;
        }
        if supported {
            break;
        }
        if idx < n {
            let rem = n - idx;
            carry[..rem].copy_from_slice(&buf[idx..n]);
            carry_len = rem;
        }
    }
    let _ = sys_close(fd);
    if supported { 2 } else { 1 }
}

#[inline]
pub(super) fn read_gs_base_fast() -> u64 {
    let mut state = FSGSBASE_STATE.load(Ordering::Relaxed);
    if state == 0 {
        state = detect_fsgsbase_support();
        FSGSBASE_STATE.store(state, Ordering::Relaxed);
    }
    if state == 2 {
        let gs_base: u64;
        // SAFETY: `AT_HWCAP2 & HWCAP2_FSGSBASE` memastikan kernel Linux mengaktifkan `CR4.FSGSBASE`
        // sehingga `rdgsbase` mengeksekusi aman di user-space tanpa syscall dan tanpa `#UD`.
        unsafe {
            asm!(
                "rdgsbase {}",
                out(reg) gs_base,
                options(nomem, nostack, preserves_flags),
            );
        }
        gs_base
    } else {
        sys_arch_prctl_get_gs().unwrap_or(0)
    }
}

/// read_fs_gs_bases_cached - Membaca `(fs_base, gs_base)` secara signal-safe tanpa `#UD` pada CPU tanpa `FSGSBASE`.
#[inline]
pub(crate) fn read_fs_gs_bases_cached() -> (u64, u64) {
    if FSGSBASE_STATE.load(Ordering::Relaxed) == 2 {
        let fs_base: u64;
        let gs_base: u64;
        // SAFETY: `FSGSBASE_STATE == 2` hanya diset setelah `AT_HWCAP2 & HWCAP2_FSGSBASE` terkonfirmasi.
        unsafe {
            asm!("rdfsbase {}", out(reg) fs_base, options(nomem, nostack, preserves_flags));
            asm!("rdgsbase {}", out(reg) gs_base, options(nomem, nostack, preserves_flags));
        }
        (fs_base, gs_base)
    } else {
        (0, sys_arch_prctl_get_gs().unwrap_or(0))
    }
}

pub(super) const TEB_PAGE_SIZE: usize = 0x2000;
pub(super) const PEB_PAGE_SIZE: usize = 0x1000;
pub(super) const TLS_SLOT_COUNT: usize = 64;
pub(super) const TLS_EXPANSION_SLOT_COUNT: usize = 1024;
pub(super) const TLS_TOTAL_SLOT_COUNT: usize = TLS_SLOT_COUNT + TLS_EXPANSION_SLOT_COUNT;
/// TlsExpansionBlock - Blok 1024 slot TLS ekspansi per-thread (`raw_slots` tepat di offset 0 untuk `gs:[0x1780]`).
#[repr(C)]
pub(super) struct TlsExpansionBlock {
    pub(super) raw_slots: [u64; TLS_EXPANSION_SLOT_COUNT],
    pub(super) ptrs: [*mut u8; TLS_EXPANSION_SLOT_COUNT],
    pub(super) gens: [u32; TLS_EXPANSION_SLOT_COUNT],
}
pub(super) const TLS_EXPANSION_PAGE_SIZE: usize = 0x5000;
const _: () = assert!(core::mem::size_of::<TlsExpansionBlock>() <= TLS_EXPANSION_PAGE_SIZE);
const _: () = assert!(core::mem::offset_of!(TlsExpansionBlock, raw_slots) == 0);
pub(super) const FLS_SLOT_COUNT: usize = 64;
pub(super) const CALL_RING_CAPACITY: usize = 32;
pub(super) const CALL_RING_LIB_MAX: usize = 24;
pub(super) const CALL_RING_NAME_MAX: usize = 40;
pub(super) const MAX_EXCEPTION_DISPATCH_DEPTH: usize = 8;

#[derive(Clone, Copy)]
pub(super) struct ApiCallRecord {
    pub(super) lib: [u8; CALL_RING_LIB_MAX],
    pub(super) lib_len: u8,
    pub(super) name: [u8; CALL_RING_NAME_MAX],
    pub(super) name_len: u8,
    pub(super) result: u64,
}

impl ApiCallRecord {
    pub(super) const fn empty() -> Self {
        Self {
            lib: [0; CALL_RING_LIB_MAX],
            lib_len: 0,
            name: [0; CALL_RING_NAME_MAX],
            name_len: 0,
            result: 0,
        }
    }
}

/// Callback destructor FLS Win64 (`PFLS_CALLBACK_FUNCTION`).
pub type FlsCallbackFn = Option<extern "win64" fn(*mut u8)>;

#[derive(Clone, Copy)]
pub(super) struct FlsSlot {
    pub(super) allocated: bool,
    pub(super) value: *mut u8,
    pub(super) callback: FlsCallbackFn,
}

impl Default for FlsSlot {
    fn default() -> Self {
        Self {
            allocated: false,
            value: core::ptr::null_mut(),
            callback: None,
        }
    }
}

pub(super) struct StaticTlsBlock {
    pub(super) ptr: NonNull<u8>,
    pub(super) size: usize,
}

pub(super) const PEB_FAST_PEB_LOCK_OFFSET: usize = 0x38;
pub(super) const PEB_LOADER_LOCK_OFFSET: usize = 0xA0;
pub(super) const PEB_NUMBER_OF_PROCESSORS_OFFSET: usize = 0xB8;
pub(super) const PEB_OS_MAJOR_VERSION_OFFSET: usize = 0x118;
pub(super) const PEB_OS_MINOR_VERSION_OFFSET: usize = 0x11C;
pub(super) const PEB_OS_BUILD_NUMBER_OFFSET: usize = 0x120;
pub(super) const PEB_OS_PLATFORM_ID_OFFSET: usize = 0x124;
pub(super) const PEB_SESSION_ID_OFFSET: usize = 0x2C0;
pub(super) const PEB_LDR_DATA_OFFSET: usize = 0x700;
pub(super) const PEB_PROCESS_PARAMETERS_OFFSET: usize = 0x800;
pub(super) const PEB_PROCESS_PARAMETERS_BLOCK_SIZE: u32 = 0x400;

/// ListEntry64 - Node linked list ganda Windows x64 (`LIST_ENTRY`, 16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListEntry64 {
    /// Pointer ke entri berikutnya (`Flink`).
    pub flink: u64,
    /// Pointer ke entri sebelumnya (`Blink`).
    pub blink: u64,
}

const _: () = assert!(core::mem::size_of::<ListEntry64>() == 16);

/// PebLdrData - Struktur `PEB_LDR_DATA` Windows x64 (`0x58` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PebLdrData {
    /// Ukuran struktur (`0x58`, `+0x00`).
    pub length: u32,
    /// Penanda loader telah diinisialisasi (`1`, `+0x04`).
    pub initialized: u8,
    /// Padding penyelarasan 3 byte (`+0x05`).
    pub padding0: [u8; 3],
    /// Handle subsistem (`+0x08`).
    pub ss_handle: u64,
    /// Kepala daftar modul urutan pemuatan (`+0x10`).
    pub in_load_order_module_list: ListEntry64,
    /// Kepala daftar modul urutan memori (`+0x20`).
    pub in_memory_order_module_list: ListEntry64,
    /// Kepala daftar modul urutan inisialisasi (`+0x30`).
    pub in_initialization_order_module_list: ListEntry64,
    /// Entri modul yang sedang diproses loader (`+0x40`, `0` saat idle).
    pub entry_in_progress: u64,
    /// Penanda proses shutdown aktif (`+0x48`).
    pub shutdown_in_progress: u8,
    /// Padding penyelarasan 7 byte (`+0x49`).
    pub padding1: [u8; 7],
    /// Handle thread shutdown (`+0x50`).
    pub shutdown_thread_id: u64,
}

const _: () = assert!(core::mem::size_of::<PebLdrData>() == 0x58);
const _: () = assert!(core::mem::offset_of!(PebLdrData, in_load_order_module_list) == 0x10);
const _: () = assert!(core::mem::offset_of!(PebLdrData, in_memory_order_module_list) == 0x20);
const _: () =
    assert!(core::mem::offset_of!(PebLdrData, in_initialization_order_module_list) == 0x30);
const _: () = assert!(core::mem::offset_of!(PebLdrData, entry_in_progress) == 0x40);
const _: () = assert!(PEB_LDR_DATA_OFFSET + core::mem::size_of::<PebLdrData>() <= PEB_PROCESS_PARAMETERS_OFFSET);

/// RtlUserProcessParameters - Header minimal `RTL_USER_PROCESS_PARAMETERS` Windows x64 fixed-width.
#[repr(C)]
pub struct RtlUserProcessParameters {
    /// Ukuran maksimum blok parameter dalam byte (`+0x00`).
    pub maximum_length: u32,
    /// Ukuran terpakai blok parameter dalam byte (`+0x04`).
    pub length: u32,
    /// Bitflag parameter proses (`+0x08`).
    pub flags: u32,
    /// Bitflag debug parameter proses (`+0x0C`).
    pub debug_flags: u32,
}

const _: () = assert!(core::mem::size_of::<RtlUserProcessParameters>() == 16);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParameters, flags) == 0x08);

/// RtlUserProcessParametersFull - Layout penuh `RTL_USER_PROCESS_PARAMETERS` Windows x64 (`0x400` byte).
#[repr(C)]
pub struct RtlUserProcessParametersFull {
    /// Ukuran maksimum blok parameter dalam byte (`+0x00`).
    pub maximum_length: u32,
    /// Ukuran terpakai blok parameter dalam byte (`+0x04`).
    pub length: u32,
    /// Bitflag parameter proses (`+0x08`, `1 = PROCESS_PARAMS_FLAG_NORMALIZED`).
    pub flags: u32,
    /// Bitflag debug (`+0x0C`).
    pub debug_flags: u32,
    /// Handle konsol (`+0x10`).
    pub console_handle: u64,
    /// Flag konsol (`+0x18`).
    pub console_flags: u32,
    /// Padding penyelarasan 4 byte (`+0x1C`).
    pub padding0: u32,
    /// Handle `stdin` (`+0x20`).
    pub std_input: u64,
    /// Handle `stdout` (`+0x28`).
    pub std_output: u64,
    /// Handle `stderr` (`+0x30`).
    pub std_error: u64,
    /// Path DOS direktori kerja aktif (`+0x38`).
    pub current_dir_dos_path: crate::runtime::process_manager::UnicodeStringLayout,
    /// Handle direktori kerja aktif (`+0x48`).
    pub current_dir_handle: u64,
    /// Daftar path pencarian DLL (`+0x50`).
    pub dll_path: crate::runtime::process_manager::UnicodeStringLayout,
    /// Path DOS executable utama (`+0x60`).
    pub image_path_name: crate::runtime::process_manager::UnicodeStringLayout,
    /// Command line DOS lengkap (`+0x70`).
    pub command_line: crate::runtime::process_manager::UnicodeStringLayout,
    /// Pointer blok environment UTF-16LE (`+0x80`).
    pub environment: u64,
    /// Field posisi/ukuran/flag jendela (`+0x88..+0xB0`).
    pub window_fields: [u32; 10],
    /// Judul jendela proses (`+0xB0`).
    pub window_title: crate::runtime::process_manager::UnicodeStringLayout,
    /// Info desktop (`+0xC0`, mis. `WinSta0\Default`).
    pub desktop_info: crate::runtime::process_manager::UnicodeStringLayout,
    /// Info shell (`+0xD0`).
    pub shell_info: crate::runtime::process_manager::UnicodeStringLayout,
    /// Data runtime opsional (`+0xE0`).
    pub runtime_data: crate::runtime::process_manager::UnicodeStringLayout,
    /// Reserved / array `DLCurrentDirectory` (`+0xF0..+0x3F0`).
    pub dl_current_dir: [u8; 0x300],
    /// Ukuran blok environment dalam byte (`+0x3F0`).
    pub environment_size: u64,
    /// Nomor versi perubahan environment (`+0x3F8`).
    pub environment_version: u64,
}

const _: () = assert!(core::mem::size_of::<RtlUserProcessParametersFull>() == 0x400);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, flags) == 0x08);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, std_input) == 0x20);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, std_output) == 0x28);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, std_error) == 0x30);
const _: () =
    assert!(core::mem::offset_of!(RtlUserProcessParametersFull, current_dir_dos_path) == 0x38);
const _: () =
    assert!(core::mem::offset_of!(RtlUserProcessParametersFull, current_dir_handle) == 0x48);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, dll_path) == 0x50);
const _: () =
    assert!(core::mem::offset_of!(RtlUserProcessParametersFull, image_path_name) == 0x60);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, command_line) == 0x70);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, environment) == 0x80);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, window_title) == 0xB0);
const _: () = assert!(core::mem::offset_of!(RtlUserProcessParametersFull, desktop_info) == 0xC0);
const _: () =
    assert!(core::mem::offset_of!(RtlUserProcessParametersFull, environment_size) == 0x3F0);

/// ProcessEnvironmentBlock - Layout minimal PEB Windows x64 fixed-width.
#[repr(C)]
pub struct ProcessEnvironmentBlock {
    /// Penanda status pewarisan alamat.
    pub inherited_address_space: u8,
    /// Penanda opsi image file execution.
    pub read_image_file_exec_options: u8,
    /// Penanda proses sedang di-debug.
    pub being_debugged: u8,
    /// Bitfield flag PEB.
    pub bit_field: u8,
    /// Padding penyelarasan 4-byte.
    pub padding0: u32,
    /// Handle mutant proses (tidak dipakai di M0).
    pub mutant: u64,
    /// Alamat basis image executable utama yang dipetakan (`+0x10`).
    pub image_base_address: u64,
    /// Pointer ke data loader PEB (`+0x18`, opsional/null).
    pub loader_data: u64,
    /// Pointer ke `RTL_USER_PROCESS_PARAMETERS` (`+0x20`).
    pub process_parameters: u64,
    /// Data subsistem opsional (`+0x28`).
    pub subsystem_data: u64,
    /// Handle heap proses default (`+0x30`, sama dengan `GetProcessHeap()`).
    pub process_heap: u64,
}

const _: () = assert!(core::mem::size_of::<ProcessEnvironmentBlock>() == 56);
const _: () = assert!(core::mem::offset_of!(ProcessEnvironmentBlock, image_base_address) == 0x10);
const _: () = assert!(core::mem::offset_of!(ProcessEnvironmentBlock, process_parameters) == 0x20);
const _: () = assert!(core::mem::offset_of!(ProcessEnvironmentBlock, subsystem_data) == 0x28);
const _: () = assert!(core::mem::offset_of!(ProcessEnvironmentBlock, process_heap) == 0x30);
const _: () = assert!(
    PEB_PROCESS_PARAMETERS_OFFSET + (PEB_PROCESS_PARAMETERS_BLOCK_SIZE as usize) <= PEB_PAGE_SIZE
);

/// ThreadEnvironmentBlock - Layout minimal TEB Windows x64 dengan offset ABI terverifikasi.
#[repr(C)]
pub struct ThreadEnvironmentBlock {
    /// Daftar handler exception (`gs:[0x00]`).
    pub exception_list: u64,
    /// Batas atas stack thread (`gs:[0x08]`).
    pub stack_base: u64,
    /// Batas bawah stack thread (`gs:[0x10]`).
    pub stack_limit: u64,
    /// Padding blok NT_TIB hingga offset `0x30`.
    pub nt_tib_padding: [u64; 3],
    /// Self-pointer ke TEB itu sendiri (`gs:[0x30]`).
    pub self_pointer: u64,
    /// Pointer lingkungan privat (`gs:[0x38]`).
    pub environment_pointer: u64,
    /// UniqueProcessId (`gs:[0x40]`).
    pub process_id: u64,
    /// UniqueThreadId (`gs:[0x48]`).
    pub thread_id: u64,
    /// Handle RPC aktif (`gs:[0x50]`).
    pub active_rpc_handle: u64,
    /// Pointer array TLS statis (`gs:[0x58]`).
    pub thread_local_storage_pointer: u64,
    /// Pointer ke `ProcessEnvironmentBlock` (`gs:[0x60]`).
    pub process_environment_block: u64,
    /// Nilai last-error thread Win32 (`gs:[0x68]`).
    pub last_error_value: u32,
    /// Padding penyelarasan hingga `LastStatusValue` pada offset `0x1250`.
    pub reserved_before_last_status: [u8; 0x1250 - 0x6C],
    /// Nilai last NTSTATUS thread (`gs:[0x1250]`, dibaca `RtlGetLastNtStatus`).
    pub last_status_value: u32,
    /// Padding penyelarasan hingga offset slot TLS `0x1480`.
    pub reserved_before_tls: [u8; 0x1480 - 0x1254],
    /// 64 slot Thread-Local Storage dinamis (`gs:[0x1480]`).
    pub tls_slots: [u64; TLS_SLOT_COUNT],
    /// Padding penyelarasan hingga `ReservedForOle` pada offset `0x1758`.
    pub reserved_before_ole: [u8; 0x1758 - 0x1680],
    /// Pointer `oletls` / `tlsdata` milik `ole32`/`combase` (`gs:[0x1758]`).
    pub reserved_for_ole: u64,
    /// Padding penyelarasan hingga `TlsExpansionSlots` pada offset `0x1780`.
    pub reserved_after_ole: [u8; 0x1780 - 0x1760],
    /// Pointer array 1024 slot TLS ekspansi (`gs:[0x1780]`).
    pub tls_expansion_slots: u64,
}

const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, stack_base) == 0x08);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, stack_limit) == 0x10);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, self_pointer) == 0x30);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, process_id) == 0x40);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, thread_id) == 0x48);
const _: () = assert!(
    core::mem::offset_of!(ThreadEnvironmentBlock, thread_local_storage_pointer) == 0x58
);
const _: () =
    assert!(core::mem::offset_of!(ThreadEnvironmentBlock, process_environment_block) == 0x60);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, last_error_value) == 0x68);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, last_status_value) == 0x1250);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, tls_slots) == 0x1480);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, reserved_for_ole) == 0x1758);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, tls_expansion_slots) == 0x1780);
const _: () = assert!(core::mem::size_of::<ThreadEnvironmentBlock>() == 0x1788);

/// HostTebPage - Pembungkus halaman TEB dengan tail pointer host di luar layout ABI Windows.
#[repr(C)]
pub(super) struct HostTebPage {
    pub(super) teb: ThreadEnvironmentBlock,
    pub(super) host_context_ptr: *mut ThreadContext,
    pub(super) syscall_dispatch: u8,
}

const _: () = assert!(core::mem::size_of::<HostTebPage>() <= TEB_PAGE_SIZE);

