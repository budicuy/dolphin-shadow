// Copyright (c) budicuy by dolphin developer 2026
//! Thread Environment Block (TEB), Process Environment Block (PEB), `ARCH_SET_GS`, dan TLS 64-slot.

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use windows_runtime::MAX_STATIC_TLS_SLOTS;
use windows_runtime::core::unwind::X64Context;

use crate::HostError;
use crate::platform::allocator::MmapAllocator;
use crate::platform::syscall::{
    ARCH_SET_GS, FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, O_CLOEXEC, O_RDONLY, PROT_READ,
    PROT_WRITE, sys_arch_prctl, sys_arch_prctl_get_gs, sys_close, sys_getpid, sys_gettid,
    sys_mmap, sys_munmap, sys_openat, sys_read, sys_write,
};

const AT_HWCAP2: u64 = 26;
const HWCAP2_FSGSBASE: u64 = 1 << 1;
static FSGSBASE_STATE: AtomicU8 = AtomicU8::new(0);

fn detect_fsgsbase_support() -> u8 {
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
fn read_gs_base_fast() -> u64 {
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

const TEB_PAGE_SIZE: usize = 0x2000;
const PEB_PAGE_SIZE: usize = 0x1000;
const TLS_SLOT_COUNT: usize = 64;
const FLS_SLOT_COUNT: usize = 64;
const CALL_RING_CAPACITY: usize = 32;
const CALL_RING_LIB_MAX: usize = 24;
const CALL_RING_NAME_MAX: usize = 40;
const MAX_EXCEPTION_DISPATCH_DEPTH: usize = 8;

#[derive(Clone, Copy)]
struct ApiCallRecord {
    lib: [u8; CALL_RING_LIB_MAX],
    lib_len: u8,
    name: [u8; CALL_RING_NAME_MAX],
    name_len: u8,
    result: u64,
}

impl ApiCallRecord {
    const fn empty() -> Self {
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
struct FlsSlot {
    allocated: bool,
    value: *mut u8,
    callback: FlsCallbackFn,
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

struct StaticTlsBlock {
    ptr: NonNull<u8>,
    size: usize,
}

const PEB_NUMBER_OF_PROCESSORS_OFFSET: usize = 0xB8;
const PEB_OS_MAJOR_VERSION_OFFSET: usize = 0x118;
const PEB_OS_MINOR_VERSION_OFFSET: usize = 0x11C;
const PEB_OS_BUILD_NUMBER_OFFSET: usize = 0x120;
const PEB_OS_PLATFORM_ID_OFFSET: usize = 0x124;
const PEB_LDR_DATA_OFFSET: usize = 0x700;
const PEB_PROCESS_PARAMETERS_OFFSET: usize = 0x800;
const PEB_PROCESS_PARAMETERS_BLOCK_SIZE: u32 = 0x400;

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
}

const _: () = assert!(core::mem::size_of::<ProcessEnvironmentBlock>() == 40);
const _: () = assert!(core::mem::offset_of!(ProcessEnvironmentBlock, image_base_address) == 0x10);
const _: () = assert!(core::mem::offset_of!(ProcessEnvironmentBlock, process_parameters) == 0x20);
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
const _: () = assert!(core::mem::size_of::<ThreadEnvironmentBlock>() == 0x1680);

/// HostTebPage - Pembungkus halaman TEB dengan tail pointer host di luar layout ABI Windows.
#[repr(C)]
struct HostTebPage {
    teb: ThreadEnvironmentBlock,
    host_context_ptr: *mut ThreadContext,
}

const _: () = assert!(core::mem::size_of::<HostTebPage>() <= TEB_PAGE_SIZE);

/// ThreadContext - Kepemilikan memori `TEB`/`PEB`, status `GS`, Static TLS `gs:[0x58]`, TLS, dan FLS.
pub struct ThreadContext {
    teb_mapping: NonNull<u8>,
    peb_mapping: NonNull<u8>,
    static_tls_array_mapping: NonNull<u8>,
    static_tls_blocks: [Option<StaticTlsBlock>; MAX_STATIC_TLS_SLOTS],
    tls_allocated_mask: u64,
    tls_ptrs: [*mut u8; TLS_SLOT_COUNT],
    tls_generations: [u32; TLS_SLOT_COUNT],
    fls_slots: [FlsSlot; FLS_SLOT_COUNT],
    fls_generations: [u32; FLS_SLOT_COUNT],
    gs_installed: bool,
    owns_peb: bool,
    control_block_ptr: *mut u8,
    alt_stack: Option<crate::platform::crash_handler::CrashAltStackGuard>,
    call_ring: [ApiCallRecord; CALL_RING_CAPACITY],
    call_ring_seq: AtomicUsize,
    exception_dispatch_stack: [Option<X64Context>; MAX_EXCEPTION_DISPATCH_DEPTH],
    exception_dispatch_depth: usize,
}

impl ThreadContext {
    /// allocate - Mengalokasikan dan menginisialisasi `TEB` dan `PEB` di memori `mmap`.
    ///
    /// # Parameters
    /// - `image_base_address`: Alamat basis image PE32+ yang sudah dipetakan.
    /// - `stack_base`: Batas atas stack thread saat masuk executable.
    /// - `stack_limit`: Batas bawah perkiraan stack thread.
    ///
    /// # Returns
    /// Instance `ThreadContext` siap dipasang ke register segmen `GS`.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila `mmap` gagal.
    ///
    /// # Context
    /// Memori `mmap` otomatis di-zero oleh kernel Linux dan dilepas saat `Drop`.
    pub fn allocate(
        image_base_address: u64,
        stack_base: u64,
        stack_limit: u64,
    ) -> Result<Self, HostError> {
        let Some(teb_len) = NonZeroUsize::new(TEB_PAGE_SIZE) else {
            return Err(HostError::IoError("invalid TEB mapping size"));
        };
        let Some(peb_len) = NonZeroUsize::new(PEB_PAGE_SIZE) else {
            return Err(HostError::IoError("invalid PEB mapping size"));
        };

        let teb_mapping = sys_mmap(
            None,
            teb_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .map_err(HostError::SyscallFailed)?;

        let peb_mapping = match sys_mmap(
            None,
            peb_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => {
                let _ = sys_munmap(teb_mapping, teb_len);
                return Err(HostError::SyscallFailed(err));
            }
        };

        let Some(tls_array_len) =
            NonZeroUsize::new(MAX_STATIC_TLS_SLOTS * core::mem::size_of::<u64>())
        else {
            let _ = sys_munmap(teb_mapping, teb_len);
            let _ = sys_munmap(peb_mapping, peb_len);
            return Err(HostError::IoError("invalid static TLS array size"));
        };
        let static_tls_array_mapping = match sys_mmap(
            None,
            tls_array_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => {
                let _ = sys_munmap(teb_mapping, teb_len);
                let _ = sys_munmap(peb_mapping, peb_len);
                return Err(HostError::SyscallFailed(err));
            }
        };

        let teb_addr = u64::try_from(teb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("TEB address exceeds 64-bit"))?;
        let peb_addr = u64::try_from(peb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("PEB address exceeds 64-bit"))?;
        let tls_array_addr = u64::try_from(static_tls_array_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("static TLS array address exceeds 64-bit"))?;

        let ldr_offset_u64 = u64::try_from(PEB_LDR_DATA_OFFSET)
            .map_err(|_| HostError::IoError("PEB LDR offset overflow"))?;
        let ldr_addr = peb_addr
            .checked_add(ldr_offset_u64)
            .ok_or(HostError::IoError("PEB LDR address overflow"))?;
        let params_offset_u64 = u64::try_from(PEB_PROCESS_PARAMETERS_OFFSET)
            .map_err(|_| HostError::IoError("PEB process parameters offset overflow"))?;
        let params_addr = peb_addr
            .checked_add(params_offset_u64)
            .ok_or(HostError::IoError("PEB process parameters address overflow"))?;

        // SAFETY: `peb_mapping` berukuran 4096 byte dan unik; seluruh offset PEB/LDR/Parameters
        // berada di dalam rentang `0x000..0xC00 <= PEB_PAGE_SIZE` yang telah dijaga const assert.
        unsafe {
            let peb_raw = peb_mapping.as_ptr();
            // Field OS versi Windows 10 x64 (10.0.19045, platform VER_PLATFORM_WIN32_NT=2, 8 CPU).
            peb_raw
                .add(PEB_NUMBER_OF_PROCESSORS_OFFSET)
                .cast::<u32>()
                .write_unaligned(8);
            peb_raw
                .add(PEB_OS_MAJOR_VERSION_OFFSET)
                .cast::<u32>()
                .write_unaligned(10);
            peb_raw
                .add(PEB_OS_MINOR_VERSION_OFFSET)
                .cast::<u32>()
                .write_unaligned(0);
            peb_raw
                .add(PEB_OS_BUILD_NUMBER_OFFSET)
                .cast::<u16>()
                .write_unaligned(19045);
            peb_raw
                .add(PEB_OS_PLATFORM_ID_OFFSET)
                .cast::<u32>()
                .write_unaligned(2);

            let load_head = ldr_addr.wrapping_add(0x10);
            let mem_head = ldr_addr.wrapping_add(0x20);
            let init_head = ldr_addr.wrapping_add(0x30);
            let ldr_ptr = peb_raw.add(PEB_LDR_DATA_OFFSET).cast::<PebLdrData>();
            ldr_ptr.write(PebLdrData {
                length: u32::try_from(core::mem::size_of::<PebLdrData>()).unwrap_or(0x58),
                initialized: 1,
                padding0: [0; 3],
                ss_handle: 0,
                in_load_order_module_list: ListEntry64 {
                    flink: load_head,
                    blink: load_head,
                },
                in_memory_order_module_list: ListEntry64 {
                    flink: mem_head,
                    blink: mem_head,
                },
                in_initialization_order_module_list: ListEntry64 {
                    flink: init_head,
                    blink: init_head,
                },
                entry_in_progress: 0,
                shutdown_in_progress: 0,
                padding1: [0; 7],
                shutdown_thread_id: 0,
            });

            let params_ptr = peb_raw
                .add(PEB_PROCESS_PARAMETERS_OFFSET)
                .cast::<RtlUserProcessParameters>();
            (*params_ptr).maximum_length = PEB_PROCESS_PARAMETERS_BLOCK_SIZE;
            (*params_ptr).length = PEB_PROCESS_PARAMETERS_BLOCK_SIZE;
            (*params_ptr).flags = 0;
            (*params_ptr).debug_flags = 0;

            let peb_ptr = peb_mapping.cast::<ProcessEnvironmentBlock>().as_ptr();
            (*peb_ptr).image_base_address = image_base_address;
            (*peb_ptr).loader_data = ldr_addr;
            (*peb_ptr).process_parameters = params_addr;
        }

        // SAFETY: `teb_mapping` berukuran 8192 byte dan unik, cukup untuk `ThreadEnvironmentBlock` (0x1680 byte).
        unsafe {
            let teb_ptr = teb_mapping.cast::<ThreadEnvironmentBlock>().as_ptr();
            (*teb_ptr).stack_base = stack_base;
            (*teb_ptr).stack_limit = stack_limit;
            (*teb_ptr).self_pointer = teb_addr;
            (*teb_ptr).process_id = u64::from(sys_getpid());
            (*teb_ptr).thread_id = u64::from(sys_gettid());
            (*teb_ptr).thread_local_storage_pointer = tls_array_addr;
            (*teb_ptr).process_environment_block = peb_addr;
        }

        Ok(Self {
            teb_mapping,
            peb_mapping,
            static_tls_array_mapping,
            static_tls_blocks: [const { None }; MAX_STATIC_TLS_SLOTS],
            tls_allocated_mask: 0,
            tls_ptrs: [core::ptr::null_mut(); TLS_SLOT_COUNT],
            tls_generations: [0; TLS_SLOT_COUNT],
            fls_slots: [FlsSlot {
                allocated: false,
                value: core::ptr::null_mut(),
                callback: None,
            }; FLS_SLOT_COUNT],
            fls_generations: [0; FLS_SLOT_COUNT],
            gs_installed: false,
            owns_peb: true,
            control_block_ptr: core::ptr::null_mut(),
            alt_stack: None,
            call_ring: [ApiCallRecord::empty(); CALL_RING_CAPACITY],
            call_ring_seq: AtomicUsize::new(0),
            exception_dispatch_stack: [None; MAX_EXCEPTION_DISPATCH_DEPTH],
            exception_dispatch_depth: 0,
        })
    }

    /// set_host_context_ptr - Menyimpan pointer `ThreadContext` pada tail `HostTebPage`.
    ///
    /// # Parameters
    /// - `ctx_ptr`: Pointer valid ke `ThreadContext` aktif yang hidup selama `GS` terpasang.
    ///
    /// # Context
    /// Memungkinkan `current_thread_context()` membaca konteks per-thread melalui `gs:[0x30]`.
    pub fn set_host_context_ptr(&mut self, ctx_ptr: *mut Self) {
        // SAFETY: `teb_mapping` berukuran `TEB_PAGE_SIZE >= size_of::<HostTebPage>()`.
        unsafe {
            let page = self.teb_mapping.cast::<HostTebPage>().as_ptr();
            (*page).host_context_ptr = ctx_ptr;
        }
    }

    /// stack_bounds - Mengembalikan batas stack thread `(stack_limit, stack_base)` dari TEB.
    ///
    /// # Returns
    /// Pasangan `(limit_bawah, base_atas)` sesuai `TEB.StackLimit` dan `TEB.StackBase`.
    ///
    /// # Context
    /// Dipakai oleh `read_guest_stack_u64` untuk mencegah pembacaan di luar stack aktif.
    pub fn stack_bounds(&self) -> (u64, u64) {
        // SAFETY: `teb_mapping` berukuran `TEB_PAGE_SIZE >= size_of::<ThreadEnvironmentBlock>()`.
        unsafe {
            let teb = self.teb_mapping.cast::<ThreadEnvironmentBlock>().as_ptr();
            ((*teb).stack_limit, (*teb).stack_base)
        }
    }

    /// set_stack_bounds - Memperbarui `TEB.StackLimit` dan `TEB.StackBase` milik thread aktif.
    ///
    /// # Parameters
    /// - `stack_limit`: Batas bawah stack thread.
    /// - `stack_base`: Batas atas stack thread.
    pub fn set_stack_bounds(&mut self, stack_limit: u64, stack_base: u64) {
        // SAFETY: `teb_mapping` berukuran `TEB_PAGE_SIZE >= size_of::<ThreadEnvironmentBlock>()`.
        unsafe {
            let teb = self.teb_mapping.cast::<ThreadEnvironmentBlock>().as_ptr();
            (*teb).stack_limit = stack_limit;
            (*teb).stack_base = stack_base;
        }
    }

    /// set_alt_stack_guard - Menyimpan guard RAII `sigaltstack` agar dilepas saat `ThreadContext` di-drop.
    ///
    /// # Parameters
    /// - `guard`: Guard `CrashAltStackGuard` milik thread ini.
    pub fn set_alt_stack_guard(&mut self, guard: Option<crate::platform::crash_handler::CrashAltStackGuard>) {
        self.alt_stack = guard;
    }

    /// record_api_call - Mencatat satu panggilan API Win32 ke ring buffer 32-entri per-thread.
    ///
    /// # Parameters
    /// - `library`: Nama DLL (dipotong maks 24 byte).
    /// - `name`: Nama simbol (dipotong maks 40 byte).
    /// - `result`: Nilai kembalian mentah 64-bit.
    ///
    /// # Context
    /// Bebas alokasi heap dan bebas lock; pembaruan `call_ring_seq` memakai `Release` setelah slot terisi
    /// agar pembacaan dari signal handler pada thread yang sama selalu konsisten.
    pub fn record_api_call(&mut self, library: &str, name: &str, result: u64) {
        let seq = self.call_ring_seq.load(Ordering::Relaxed);
        let slot_idx = seq % CALL_RING_CAPACITY;
        let lib_bytes = library.as_bytes();
        let lib_len = lib_bytes.len().min(CALL_RING_LIB_MAX);
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len().min(CALL_RING_NAME_MAX);
        let rec = &mut self.call_ring[slot_idx];
        rec.lib[..lib_len].copy_from_slice(&lib_bytes[..lib_len]);
        rec.lib_len = u8::try_from(lib_len).unwrap_or(0);
        rec.name[..name_len].copy_from_slice(&name_bytes[..name_len]);
        rec.name_len = u8::try_from(name_len).unwrap_or(0);
        rec.result = result;
        self.call_ring_seq
            .store(seq.wrapping_add(1), Ordering::Release);
    }

    /// format_call_ring_into - Memformat riwayat panggilan API terakhir ke buffer stack tanpa alokasi.
    ///
    /// # Parameters
    /// - `out`: Buffer tujuan UTF-8/ASCII.
    ///
    /// # Returns
    /// Jumlah byte valid yang ditulis ke `out` (`0` bila ring masih kosong).
    ///
    /// # Context
    /// 100% async-signal-safe: melewati slot yang berpotensi sedang ditulis saat sinyal datang.
    pub fn format_call_ring_into(&self, out: &mut [u8]) -> usize {
        let total = self.call_ring_seq.load(Ordering::Acquire);
        if total == 0 || out.is_empty() {
            return 0;
        }
        // Lewati maksimal 1 slot tertua ketika sudah wrap agar tidak bertabrakan dengan slot `total % 32`
        // yang mungkin sedang ditimpa tepat saat sinyal crash terjadi pada thread ini.
        let count = total.min(CALL_RING_CAPACITY - 1);
        let start = total.wrapping_sub(count);
        let mut pos = 0usize;
        ring_push_bytes(out, &mut pos, b"[RING] recent Win32 calls:\n");
        for offset in 0..count {
            let idx = start.wrapping_add(offset) % CALL_RING_CAPACITY;
            let rec = &self.call_ring[idx];
            let lib_len = usize::from(rec.lib_len).min(CALL_RING_LIB_MAX);
            let name_len = usize::from(rec.name_len).min(CALL_RING_NAME_MAX);
            ring_push_bytes(out, &mut pos, b"  ");
            ring_push_bytes(out, &mut pos, &rec.lib[..lib_len]);
            ring_push_bytes(out, &mut pos, b"!");
            ring_push_bytes(out, &mut pos, &rec.name[..name_len]);
            ring_push_bytes(out, &mut pos, b" -> 0x");
            ring_push_hex_u64(out, &mut pos, rec.result);
            ring_push_bytes(out, &mut pos, b"\n");
        }
        pos
    }

    /// dump_call_ring_to_stderr - Mencetak ring buffer 32 panggilan terakhir ke `stderr` secara async-signal-safe.
    ///
    /// # Context
    /// Hanya memakai buffer stack 2048 byte dan `sys_write(2, ...)`, aman dari signal handler `[CRASH]`.
    pub fn dump_call_ring_to_stderr(&self) {
        let mut buf = [0u8; 2048];
        let written = self.format_call_ring_into(&mut buf);
        if written > 0 {
            let _ = sys_write(FileDescriptor::STANDARD_ERROR, &buf[..written]);
        }
    }

    /// push_exception_dispatch_context - Menyimpan `X64Context` guest saat `RaiseException` masuk frame host.
    ///
    /// # Parameters
    /// - `context`: Salinan penuh `X64Context` pada titik pemanggilan `RaiseException`.
    ///
    /// # Returns
    /// `true` jika berhasil disimpan, `false` bila kedalaman nested exception mencapai batas (8).
    ///
    /// # Context
    /// Memungkinkan `RtlUnwindEx` melompati frame Rust host (tanpa `.pdata`) kembali ke stack guest.
    pub fn push_exception_dispatch_context(&mut self, context: X64Context) -> bool {
        if self.exception_dispatch_depth >= MAX_EXCEPTION_DISPATCH_DEPTH {
            return false;
        }
        self.exception_dispatch_stack[self.exception_dispatch_depth] = Some(context);
        self.exception_dispatch_depth = self.exception_dispatch_depth.saturating_add(1);
        true
    }

    /// pop_exception_dispatch_context - Mengeluarkan `X64Context` teratas dari tumpukan dispatch exception.
    ///
    /// # Returns
    /// `Some(X64Context)` bila tumpukan tidak kosong.
    pub fn pop_exception_dispatch_context(&mut self) -> Option<X64Context> {
        if self.exception_dispatch_depth == 0 {
            return None;
        }
        self.exception_dispatch_depth -= 1;
        self.exception_dispatch_stack[self.exception_dispatch_depth].take()
    }

    /// pop_exception_dispatch_context_above - Mencari dan mengeluarkan konteks guest dengan `rsp >= min_rsp`.
    ///
    /// # Parameters
    /// - `min_rsp`: Nilai `rsp` frame saat ini yang menabrak batas frame host tanpa `.pdata`.
    ///
    /// # Returns
    /// `Some(X64Context)` dari konteks exception guest di atas `min_rsp`, atau `None`.
    pub fn pop_exception_dispatch_context_above(&mut self, min_rsp: u64) -> Option<X64Context> {
        while self.exception_dispatch_depth > 0 {
            self.exception_dispatch_depth -= 1;
            if let Some(ctx) = self.exception_dispatch_stack[self.exception_dispatch_depth].take()
                && ctx.rsp >= min_rsp
            {
                return Some(ctx);
            }
        }
        None
    }

    /// prune_exception_dispatch_contexts_below - Membersihkan konteks exception basi yang `rsp <= target_rsp`.
    ///
    /// # Parameters
    /// - `target_rsp`: Nilai `rsp` tujuan lompatan `RtlUnwindEx`.
    ///
    /// # Context
    /// Dipanggil tepat sebelum `restore_and_jump_x64_context` agar exception berikutnya tetap bersih.
    pub fn prune_exception_dispatch_contexts_below(&mut self, target_rsp: u64) {
        while self.exception_dispatch_depth > 0 {
            let top_rsp = self.exception_dispatch_stack[self.exception_dispatch_depth - 1]
                .map_or(0, |c| c.rsp);
            if top_rsp <= target_rsp {
                self.exception_dispatch_depth -= 1;
                self.exception_dispatch_stack[self.exception_dispatch_depth] = None;
            } else {
                break;
            }
        }
    }

    /// clear_host_context_ptr - Mengosongkan pointer `ThreadContext` pada tail `HostTebPage`.
    ///
    /// # Context
    /// Dipanggil saat teardown agar `gs:[0x30]` tidak lagi menunjuk konteks yang sudah di-drop.
    pub fn clear_host_context_ptr(&mut self) {
        // SAFETY: `teb_mapping` berukuran `TEB_PAGE_SIZE >= size_of::<HostTebPage>()`.
        unsafe {
            let page = self.teb_mapping.cast::<HostTebPage>().as_ptr();
            (*page).host_context_ptr = core::ptr::null_mut();
        }
    }

    /// current_thread_context - Membaca pointer `ThreadContext` thread aktif dari `gs:[0x30]`.
    ///
    /// # Returns
    /// `Some(*mut ThreadContext)` bila tail `HostTebPage` non-null.
    ///
    /// # Safety
    /// Pemanggil wajib memastikan register segmen `GS` thread aktif sudah terpasang lewat `install_gs()`.
    ///
    /// # Context
    /// Operasi lock-free murni; dipakai agar `Tls*`, `Fls*`, dan `GetLastError` terisolasi per thread.
    pub unsafe fn current_thread_context() -> Option<*mut Self> {
        let gs_base = read_gs_base_fast();
        if gs_base == 0 {
            return None;
        }
        let teb_addr: usize;
        // SAFETY: `gs_base != 0` baru diverifikasi lewat `rdgsbase`/`ARCH_GET_GS` dan menunjuk `HostTebPage` aktif.
        unsafe {
            asm!(
                "mov {}, gs:[0x30]",
                out(reg) teb_addr,
                options(nostack, readonly, preserves_flags),
            );
        }
        if teb_addr == 0 {
            return None;
        }
        let page_ptr = core::ptr::with_exposed_provenance::<HostTebPage>(teb_addr);
        // SAFETY: `teb_addr` berasal dari `self_pointer` `HostTebPage` milik thread aktif.
        let ctx_ptr = unsafe { (*page_ptr).host_context_ptr };
        if ctx_ptr.is_null() {
            None
        } else {
            Some(ctx_ptr)
        }
    }

    /// fast_current_tid - Membaca Linux TID thread aktif dari `gs:[0x48]` tanpa syscall bila TEB terpasang.
    ///
    /// # Returns
    /// Thread ID 32-bit (`u32`) milik thread aktif; jatuh ke `sys_gettid()` bila `GS` belum terpasang.
    ///
    /// # Context
    /// Jalur panas `EnterCriticalSection`/`LeaveCriticalSection`/`GetCurrentThreadId` bebas syscall.
    #[inline]
    pub fn fast_current_tid() -> u32 {
        let gs_base = read_gs_base_fast();
        if gs_base != 0 {
            let tid_u64: u64;
            // SAFETY: `gs_base != 0` menjamin `GS` menunjuk `ThreadEnvironmentBlock` valid dengan `thread_id` di `+0x48`.
            unsafe {
                asm!(
                    "mov {}, gs:[0x48]",
                    out(reg) tid_u64,
                    options(nostack, readonly, preserves_flags),
                );
            }
            if let Ok(tid) = u32::try_from(tid_u64)
                && tid != 0
            {
                return tid;
            }
        }
        sys_gettid()
    }

    /// set_control_block_ptr - Mengaitkan `ThreadControlBlock` mentah dengan konteks thread ini.
    ///
    /// # Parameters
    /// - `ptr`: Pointer opaque ke `ThreadControlBlock`.
    ///
    /// # Context
    /// Dipakai oleh `ExitThread` untuk men-set `exit_code` dan membangunkan `done_event`.
    pub fn set_control_block_ptr(&mut self, ptr: *mut u8) {
        self.control_block_ptr = ptr;
    }

    /// control_block_ptr - Mengembalikan pointer opaque `ThreadControlBlock` milik thread ini.
    ///
    /// # Returns
    /// Pointer mentah (null untuk main thread bila belum dikaitkan).
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn control_block_ptr(&self) -> *mut u8 {
        self.control_block_ptr
    }

    /// peb_image_base - Mengembalikan `image_base_address` dari `PEB` aktif.
    ///
    /// # Returns
    /// Alamat basis executable utama.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn peb_image_base(&self) -> u64 {
        // SAFETY: `peb_mapping` valid selama `self` hidup.
        unsafe {
            self.peb_mapping
                .cast::<ProcessEnvironmentBlock>()
                .as_ref()
                .image_base_address
        }
    }

    /// set_peb_image_base - Memperbarui `PEB.ImageBaseAddress` setelah executable utama dipetakan.
    ///
    /// # Parameters
    /// - `image_base_address`: Alamat basis image executable utama (`HMODULE`).
    ///
    /// # Context
    /// Diperlukan karena `ThreadContext` utama dialokasikan sebelum `load_executable_bytes`.
    pub fn set_peb_image_base(&mut self, image_base_address: u64) {
        // SAFETY: `peb_mapping` berukuran 4096 byte dan valid selama `self` hidup.
        unsafe {
            self.peb_mapping
                .cast::<ProcessEnvironmentBlock>()
                .as_mut()
                .image_base_address = image_base_address;
        }
    }

    /// teb_thread_id - Mengembalikan `thread_id` tersimpan pada `TEB`.
    ///
    /// # Returns
    /// Thread ID 32-bit.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn teb_thread_id(&self) -> u32 {
        u32::try_from(self.teb().thread_id).unwrap_or(0)
    }

    /// refresh_thread_id - Memperbarui `TEB.thread_id` memakai `sys_gettid()` aktif.
    ///
    /// # Context
    /// Dipanggil tepat di dalam thread child baru setelah `clone`.
    pub fn refresh_thread_id(&mut self) {
        self.teb_mut().thread_id = u64::from(sys_gettid());
    }

    /// static_tls_array_ptr - Mengembalikan pointer tabel `gs:[0x58]` untuk inspeksi/verifikasi.
    ///
    /// # Returns
    /// Alamat tabel pointer Static TLS 64-slot.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn static_tls_array_ptr(&self) -> u64 {
        self.teb().thread_local_storage_pointer
    }

    /// install_gs - Memasang alamat `TEB` sebagai basis register segmen `GS` thread aktif.
    ///
    /// # Returns
    /// `Ok(())` bila `arch_prctl(ARCH_SET_GS)` berhasil.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila kernel menolak alamat.
    ///
    /// # Context
    /// Hanya boleh dipanggil ketika `self` tetap hidup selama kode PE64 berjalan.
    pub fn install_gs(&mut self) -> Result<(), HostError> {
        let teb_addr = u64::try_from(self.teb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("TEB address exceeds 64-bit"))?;
        let tid = u64::from(sys_gettid());
        // SAFETY: `teb_mapping` dimiliki eksklusif oleh `self` dan berukuran `TEB_PAGE_SIZE`.
        unsafe {
            (*self.teb_mapping.cast::<ThreadEnvironmentBlock>().as_ptr()).thread_id = tid;
        }
        sys_arch_prctl(ARCH_SET_GS, teb_addr).map_err(HostError::SyscallFailed)?;
        self.gs_installed = true;
        Ok(())
    }

    /// reset_gs - Mengembalikan basis register segmen `GS` ke `0` bila sebelumnya terpasang.
    ///
    /// # Context
    /// Mencegah `GS` menunjuk ke alamat `TEB` yang sudah di-`munmap`.
    pub fn reset_gs(&mut self) {
        if self.gs_installed {
            let _ = sys_arch_prctl(ARCH_SET_GS, 0);
            self.gs_installed = false;
        }
    }

    /// is_gs_installed - Mengembalikan apakah basis register `GS` saat ini menunjuk `TEB` ini.
    ///
    /// # Returns
    /// `true` jika `install_gs` sudah dipanggil dan belum di-reset.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn is_gs_installed(&self) -> bool {
        self.gs_installed
    }

    /// teb - Mengembalikan referensi immutable ke `ThreadEnvironmentBlock`.
    ///
    /// # Returns
    /// Referensi `&ThreadEnvironmentBlock`.
    ///
    /// # Context
    /// Aman karena `self` memiliki pemetaan `teb_mapping` secara eksklusif.
    pub fn teb(&self) -> &ThreadEnvironmentBlock {
        // SAFETY: `teb_mapping` terinisialisasi, aligned halaman, dan dimiliki eksklusif oleh `self`.
        unsafe { self.teb_mapping.cast::<ThreadEnvironmentBlock>().as_ref() }
    }

    /// teb_mut - Mengembalikan referensi mutable ke `ThreadEnvironmentBlock`.
    ///
    /// # Returns
    /// Referensi `&mut ThreadEnvironmentBlock`.
    ///
    /// # Context
    /// Aman karena `self` memiliki pemetaan `teb_mapping` secara eksklusif.
    pub fn teb_mut(&mut self) -> &mut ThreadEnvironmentBlock {
        // SAFETY: `teb_mapping` terinisialisasi, aligned halaman, dan dimiliki eksklusif oleh `self`.
        unsafe { self.teb_mapping.cast::<ThreadEnvironmentBlock>().as_mut() }
    }

    /// get_last_error - Membaca nilai `last_error_value` dari TEB aktif.
    ///
    /// # Returns
    /// Kode error Win32 32-bit.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn get_last_error(&self) -> u32 {
        self.teb().last_error_value
    }

    /// set_last_error - Menulis nilai `last_error_value` ke TEB aktif.
    ///
    /// # Parameters
    /// - `code`: Kode error Win32 32-bit.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn set_last_error(&mut self, code: u32) {
        self.teb_mut().last_error_value = code;
    }

    /// get_last_nt_status - Membaca `LastStatusValue` (`gs:[0x1250]`) dari TEB thread ini.
    ///
    /// # Returns
    /// Nilai `NTSTATUS` terakhir thread dalam format `u32`.
    ///
    /// # Context
    /// Dipanggil oleh `ntdll.dll!RtlGetLastNtStatus`.
    pub fn get_last_nt_status(&self) -> u32 {
        self.teb().last_status_value
    }

    /// set_last_nt_status - Menyimpan `LastStatusValue` (`gs:[0x1250]`) ke TEB thread ini.
    ///
    /// # Parameters
    /// - `status`: Kode `NTSTATUS` 32-bit.
    ///
    /// # Context
    /// Dipanggil oleh handler Win32/NT yang melaporkan status NT spesifik (mis. `STATUS_PROCESS_IS_TERMINATING`).
    pub fn set_last_nt_status(&mut self, status: u32) {
        self.teb_mut().last_status_value = status;
    }

    /// tls_alloc - Mengalokasikan satu indeks TLS kosong dari 64 slot yang tersedia.
    ///
    /// # Returns
    /// `Some(index)` pada rentang `0..64`, atau `None` jika seluruh slot sudah terpakai.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_alloc(&mut self) -> Option<u32> {
        for index in 0..TLS_SLOT_COUNT {
            let bit = 1u64 << index;
            if (self.tls_allocated_mask & bit) == 0 {
                self.tls_allocated_mask |= bit;
                if let Some(slot) = self.teb_mut().tls_slots.get_mut(index) {
                    *slot = 0;
                }
                if let Some(ptr_slot) = self.tls_ptrs.get_mut(index) {
                    *ptr_slot = core::ptr::null_mut();
                }
                return u32::try_from(index).ok();
            }
        }
        None
    }

    /// tls_get_value - Membaca nilai slot TLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    ///
    /// # Returns
    /// `Some(value)` bila indeks valid dan sedang teralokasi.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_get_value(&self, index: u32) -> Option<u64> {
        let idx = usize::try_from(index).ok()?;
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return None;
        }
        self.teb().tls_slots.get(idx).copied()
    }

    /// tls_set_value - Menyimpan nilai 64-bit ke dalam slot TLS `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    /// - `value`: Nilai pointer atau integer 64-bit.
    ///
    /// # Returns
    /// `true` jika slot valid dan diperbarui, `false` selain itu.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_set_value(&mut self, index: u32, value: u64) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return false;
        }
        if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
            *slot = value;
            true
        } else {
            false
        }
    }

    /// tls_get_ptr - Membaca pointer TLS pada `index` dengan menjaga strict provenance.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila indeks valid dan sedang teralokasi.
    ///
    /// # Context
    /// Mempertahankan provenance pointer asli tanpa round-trip integer-ke-pointer.
    pub fn tls_get_ptr(&self, index: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return None;
        }
        self.tls_ptrs.get(idx).copied()
    }

    /// tls_set_ptr - Menyimpan pointer TLS dengan provenance utuh serta menyinkronkan `TEB.tls_slots`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    /// - `value`: Pointer `*mut u8` (boleh null atau sentinel tanpa provenance).
    ///
    /// # Returns
    /// `true` jika slot valid dan diperbarui, `false` selain itu.
    ///
    /// # Context
    /// Menyimpan `*mut u8` asli di `tls_ptrs` dan alamat numeriknya di `gs:[0x1480]`.
    pub fn tls_set_ptr(&mut self, index: u32, value: *mut u8) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return false;
        }
        let raw_addr = u64::try_from(value.addr()).unwrap_or(0);
        if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
            *slot = raw_addr;
        } else {
            return false;
        }
        if let Some(ptr_slot) = self.tls_ptrs.get_mut(idx) {
            *ptr_slot = value;
            true
        } else {
            false
        }
    }

    /// allocate_static_tls_block - Mematerialisasi blok `.tls` modul ke slot `gs:[0x58][slot]`.
    ///
    /// # Parameters
    /// - `slot`: Indeks slot Static TLS (`0..MAX_STATIC_TLS_SLOTS`).
    /// - `template`: Byte raw data template `.tls` dari modul.
    /// - `zero_fill`: Jumlah byte nol tambahan setelah `template`.
    ///
    /// # Returns
    /// Pointer `NonNull<u8>` blok Static TLS milik thread ini.
    ///
    /// # Errors
    /// Mengembalikan `HostError::IoError` bila slot penuh atau ukuran overflow.
    ///
    /// # Context
    /// Pointer blok disimpan ke tabel `static_tls_array_mapping` yang ditunjuk `gs:[0x58]`.
    pub fn allocate_static_tls_block(
        &mut self,
        slot: u32,
        template: &[u8],
        zero_fill: usize,
    ) -> Result<NonNull<u8>, HostError> {
        let index = usize::try_from(slot).map_err(|_| HostError::IoError("TLS slot overflow"))?;
        if index >= MAX_STATIC_TLS_SLOTS {
            return Err(HostError::IoError("static TLS slot capacity exhausted"));
        }
        let total = template
            .len()
            .checked_add(zero_fill)
            .ok_or(HostError::IoError("static TLS size overflow"))?
            .max(1);
        let layout = Layout::from_size_align(total, 16)
            .map_err(|_| HostError::IoError("invalid static TLS layout"))?;
        let allocator = MmapAllocator::new();
        // SAFETY: `layout` valid dan non-nol.
        let raw = unsafe { allocator.alloc(layout) };
        let ptr = NonNull::new(raw).ok_or(HostError::IoError("failed to allocate static TLS block"))?;

        // SAFETY: `ptr` valid dan writable sepanjang `total >= template.len() + zero_fill`.
        unsafe {
            core::ptr::write_bytes(ptr.as_ptr(), 0, total);
            if !template.is_empty() {
                core::ptr::copy_nonoverlapping(template.as_ptr(), ptr.as_ptr(), template.len());
            }
        }

        if let Some(old_block) = self.static_tls_blocks[index].replace(StaticTlsBlock {
            ptr,
            size: total,
        }) && let Ok(old_layout) = Layout::from_size_align(old_block.size, 16)
        {
            // SAFETY: Blok lama dimiliki eksklusif oleh slot ini dan dilepas tepat sekali.
            unsafe { allocator.dealloc(old_block.ptr.as_ptr(), old_layout) };
        }

        let ptr_addr = u64::try_from(ptr.as_ptr().addr())
            .map_err(|_| HostError::IoError("static TLS pointer exceeds 64-bit"))?;
        // SAFETY: `static_tls_array_mapping` memiliki `MAX_STATIC_TLS_SLOTS` elemen `u64`.
        unsafe {
            let table = self.static_tls_array_mapping.cast::<AtomicU64>().as_ptr();
            (*table.add(index)).store(ptr_addr, Ordering::Release);
        }

        Ok(ptr)
    }

    /// try_populate_static_tls_slot - Mengisi slot Static TLS kosong pada array `gs:[0x58]` thread lain.
    ///
    /// # Parameters
    /// - `tls_array_ptr`: Alamat tabel `gs:[0x58]` milik thread target.
    /// - `slot`: Indeks slot Static TLS (`0..MAX_STATIC_TLS_SLOTS`).
    /// - `template`: Byte raw data template `.tls` dari modul.
    /// - `zero_fill`: Jumlah byte nol tambahan setelah `template`.
    ///
    /// # Returns
    /// `Ok(Some((ptr, total)))` bila slot sebelumnya nol dan berhasil diisi lewat CAS,
    /// `Ok(None)` bila slot sudah terisi.
    ///
    /// # Errors
    /// Mengembalikan `HostError::IoError` bila slot di luar batas atau alokasi overflow.
    ///
    /// # Safety
    /// Pemanggil wajib menjamin `tls_array_ptr` tetap ter-map (`MAX_STATIC_TLS_SLOTS * 8` byte)
    /// selama fungsi ini berjalan (misalnya di bawah `ACTIVE_RUNTIME` lock).
    pub unsafe fn try_populate_static_tls_slot(
        tls_array_ptr: u64,
        slot: u32,
        template: &[u8],
        zero_fill: usize,
    ) -> Result<Option<(NonNull<u8>, usize)>, HostError> {
        if tls_array_ptr == 0 {
            return Ok(None);
        }
        let index = usize::try_from(slot).map_err(|_| HostError::IoError("TLS slot overflow"))?;
        if index >= MAX_STATIC_TLS_SLOTS {
            return Err(HostError::IoError("static TLS slot capacity exhausted"));
        }
        let arr_usize = usize::try_from(tls_array_ptr)
            .map_err(|_| HostError::IoError("TLS array pointer overflow"))?;
        let table = core::ptr::with_exposed_provenance::<AtomicU64>(arr_usize);
        // SAFETY: Pemanggil menjamin `tls_array_ptr` valid sepanjang `MAX_STATIC_TLS_SLOTS * 8` byte.
        let slot_ref = unsafe { &*table.add(index) };
        if slot_ref.load(Ordering::Acquire) != 0 {
            return Ok(None);
        }
        let total = template
            .len()
            .checked_add(zero_fill)
            .ok_or(HostError::IoError("static TLS size overflow"))?
            .max(1);
        let layout = Layout::from_size_align(total, 16)
            .map_err(|_| HostError::IoError("invalid static TLS layout"))?;
        let allocator = MmapAllocator::new();
        // SAFETY: `layout` valid dan non-nol.
        let raw = unsafe { allocator.alloc(layout) };
        let ptr =
            NonNull::new(raw).ok_or(HostError::IoError("failed to allocate static TLS block"))?;
        // SAFETY: `ptr` baru dialokasikan dan writable sepanjang `total >= template.len()`.
        unsafe {
            core::ptr::write_bytes(ptr.as_ptr(), 0, total);
            if !template.is_empty() {
                core::ptr::copy_nonoverlapping(template.as_ptr(), ptr.as_ptr(), template.len());
            }
        }
        let ptr_addr = u64::try_from(ptr.as_ptr().addr())
            .map_err(|_| HostError::IoError("static TLS pointer exceeds 64-bit"))?;
        if slot_ref
            .compare_exchange(0, ptr_addr, Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            Ok(Some((ptr, total)))
        } else {
            // SAFETY: CAS gagal sehingga tidak ada thread lain yang melihat `ptr`.
            unsafe { allocator.dealloc(ptr.as_ptr(), layout) };
            Ok(None)
        }
    }

    /// fls_alloc - Mengalokasikan satu slot Fiber-Local Storage (FLS) dengan destructor opsional.
    ///
    /// # Parameters
    /// - `callback`: Fungsi `extern "win64" fn(*mut u8)` yang dipanggil saat `FlsFree` atau exit.
    ///
    /// # Returns
    /// `Some(index)` pada rentang `0..64`, atau `None` jika slot penuh.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn fls_alloc(&mut self, callback: FlsCallbackFn) -> Option<u32> {
        for (index, slot) in self.fls_slots.iter_mut().enumerate() {
            if !slot.allocated {
                slot.allocated = true;
                slot.value = core::ptr::null_mut();
                slot.callback = callback;
                return u32::try_from(index).ok();
            }
        }
        None
    }

    /// fls_get_value - Membaca nilai pointer FLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS hasil `fls_alloc`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila slot valid dan teralokasi.
    ///
    /// # Context
    /// Menjaga strict provenance pointer asli.
    pub fn fls_get_value(&self, index: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        let slot = self.fls_slots.get(idx)?;
        if !slot.allocated {
            return None;
        }
        Some(slot.value)
    }

    /// fls_set_value - Menyimpan nilai pointer FLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS hasil `fls_alloc`.
    /// - `value`: Pointer nilai yang akan disimpan.
    ///
    /// # Returns
    /// `true` jika slot valid dan diperbarui.
    ///
    /// # Context
    /// Menjaga strict provenance pointer asli.
    pub fn fls_set_value(&mut self, index: u32, value: *mut u8) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        let Some(slot) = self.fls_slots.get_mut(idx) else {
            return false;
        };
        if !slot.allocated {
            return false;
        }
        slot.value = value;
        true
    }

    /// take_fls_entry - Mengosongkan slot FLS dan mengembalikan `(callback, value)` untuk dipanggil di luar borrow.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS yang akan dilepas.
    ///
    /// # Returns
    /// `Some((callback, value))` jika slot valid dan berhasil dibebaskan.
    ///
    /// # Context
    /// Memungkinkan pemanggil melepas borrow `&mut RuntimeState` sebelum memanggil callback Win64.
    pub fn take_fls_entry(&mut self, index: u32) -> Option<(FlsCallbackFn, *mut u8)> {
        let idx = usize::try_from(index).ok()?;
        let slot = self.fls_slots.get_mut(idx)?;
        if !slot.allocated {
            return None;
        }
        let cb = slot.callback.take();
        let val = slot.value;
        slot.value = core::ptr::null_mut();
        slot.allocated = false;
        Some((cb, val))
    }

    /// take_all_fls_destructors - Mengosongkan seluruh slot FLS aktif dan mengembalikan callback pending.
    ///
    /// # Returns
    /// Array callback dan jumlah elemen aktif yang siap dieksekusi di luar borrow.
    ///
    /// # Context
    /// Mencegah reentransi `&mut RuntimeState` saat destructor FLS memanggil API Win64.
    pub fn take_all_fls_destructors(&mut self) -> ([(FlsCallbackFn, *mut u8); FLS_SLOT_COUNT], usize) {
        let mut pending = [(None, core::ptr::null_mut()); FLS_SLOT_COUNT];
        let mut count = 0usize;
        for slot in &mut self.fls_slots {
            if slot.allocated {
                let cb = slot.callback.take();
                let val = slot.value;
                slot.value = core::ptr::null_mut();
                slot.allocated = false;
                if cb.is_some() && !val.is_null() {
                    pending[count] = (cb, val);
                    count = count.saturating_add(1);
                }
            }
        }
        (pending, count)
    }

    /// fls_free - Membebaskan slot FLS dan memanggil destructor jika terpasang serta nilai non-null.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS yang akan dilepas.
    ///
    /// # Returns
    /// `true` jika slot valid dan berhasil dibebaskan.
    ///
    /// # Context
    /// Destructor dipanggil di luar borrow `self.fls_slots` agar aman terhadap reentransi.
    pub fn fls_free(&mut self, index: u32) -> bool {
        let Some((callback, value)) = self.take_fls_entry(index) else {
            return false;
        };
        if let Some(func) = callback
            && !value.is_null()
        {
            func(value);
        }
        true
    }

    /// run_fls_destructors - Menjalankan seluruh destructor FLS aktif sebelum proses/thread berakhir.
    ///
    /// # Context
    /// Setiap slot dikosongkan sebelum callback dipanggil agar tidak pernah terpanggil dua kali.
    pub fn run_fls_destructors(&mut self) {
        let (pending, count) = self.take_all_fls_destructors();
        for (callback, value) in pending.into_iter().take(count) {
            if let Some(func) = callback {
                func(value);
            }
        }
    }

    /// tls_get_ptr_slot_gen - Membaca slot TLS sambil mereset nilai basi bila generasi proses berubah.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS (`0..64`).
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila `index < 64` (otomatis `null` jika slot baru dialokasikan ulang).
    ///
    /// # Context
    /// Mencegah kebocoran pointer basi antar-thread setelah `TlsFree` diikuti `TlsAlloc`.
    pub fn tls_get_ptr_slot_gen(&mut self, index: u32, process_gen: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        if idx >= TLS_SLOT_COUNT {
            return None;
        }
        if self.tls_generations[idx] != process_gen {
            self.tls_generations[idx] = process_gen;
            self.tls_ptrs[idx] = core::ptr::null_mut();
            if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
                *slot = 0;
            }
        }
        self.tls_ptrs.get(idx).copied()
    }

    /// tls_set_ptr_slot_gen - Menyimpan slot TLS dan menyinkronkan generasi proses-wide.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS (`0..64`).
    /// - `value`: Pointer `*mut u8` dengan strict provenance.
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `true` jika `index < 64` dan slot berhasil diperbarui.
    ///
    /// # Context
    /// Mencegah penulisan/pembacaan nilai basi setelah reuse slot oleh thread lain.
    pub fn tls_set_ptr_slot_gen(&mut self, index: u32, value: *mut u8, process_gen: u32) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= TLS_SLOT_COUNT {
            return false;
        }
        self.tls_generations[idx] = process_gen;
        let raw_addr = u64::try_from(value.addr()).unwrap_or(0);
        if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
            *slot = raw_addr;
        } else {
            return false;
        }
        if let Some(ptr_slot) = self.tls_ptrs.get_mut(idx) {
            *ptr_slot = value;
            true
        } else {
            false
        }
    }

    /// fls_get_value_gen - Membaca nilai FLS per-thread sambil memeriksa generasi proses-wide.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS (`0..64`).
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila `index < 64` (`null` jika slot baru dialokasikan ulang).
    ///
    /// # Context
    /// Memungkinkan slot FLS yang dialokasikan main thread dibaca aman oleh worker thread.
    pub fn fls_get_value_gen(&mut self, index: u32, process_gen: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        if idx >= FLS_SLOT_COUNT {
            return None;
        }
        if self.fls_generations[idx] != process_gen {
            self.fls_generations[idx] = process_gen;
            self.fls_slots[idx].value = core::ptr::null_mut();
        }
        Some(self.fls_slots[idx].value)
    }

    /// fls_set_value_gen - Menyimpan nilai FLS per-thread dan menyinkronkan generasi proses-wide.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS (`0..64`).
    /// - `value`: Pointer nilai FLS.
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `true` jika `index < 64` dan nilai berhasil disimpan.
    ///
    /// # Context
    /// Memungkinkan slot FLS yang dialokasikan main thread diisi aman oleh worker thread.
    pub fn fls_set_value_gen(&mut self, index: u32, value: *mut u8, process_gen: u32) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= FLS_SLOT_COUNT {
            return false;
        }
        self.fls_generations[idx] = process_gen;
        self.fls_slots[idx].value = value;
        true
    }

    /// take_fls_value_for_slot - Mengambil dan mengosongkan nilai FLS satu slot pada thread ini.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS (`0..64`).
    /// - `process_gen`: Counter generasi slot saat ini sebelum di-free.
    ///
    /// # Returns
    /// Pointer nilai yang tersimpan bila cocok dengan generasi aktif, selain itu null.
    ///
    /// # Context
    /// Dipanggil oleh `FlsFree` untuk mengeksekusi destructor di luar lock.
    pub fn take_fls_value_for_slot(&mut self, index: u32, process_gen: u32) -> *mut u8 {
        let Ok(idx) = usize::try_from(index) else {
            return core::ptr::null_mut();
        };
        if idx >= FLS_SLOT_COUNT {
            return core::ptr::null_mut();
        }
        if self.fls_generations[idx] != process_gen {
            self.fls_generations[idx] = process_gen;
            self.fls_slots[idx].value = core::ptr::null_mut();
            return core::ptr::null_mut();
        }
        let val = self.fls_slots[idx].value;
        self.fls_slots[idx].value = core::ptr::null_mut();
        val
    }

    /// snapshot_fls_values - Mengambil salinan seluruh nilai FLS non-null milik thread ini untuk exit.
    ///
    /// # Returns
    /// Tuple `(values, generations)` ukuran `FLS_SLOT_COUNT`.
    ///
    /// # Context
    /// Seluruh slot lokal di-reset ke null agar destructor tidak pernah dipanggil ganda.
    pub fn snapshot_and_clear_fls_values(
        &mut self,
    ) -> ([*mut u8; FLS_SLOT_COUNT], [u32; FLS_SLOT_COUNT]) {
        let mut vals = [core::ptr::null_mut(); FLS_SLOT_COUNT];
        let gens = self.fls_generations;
        for (idx, slot) in self.fls_slots.iter_mut().enumerate() {
            vals[idx] = slot.value;
            slot.value = core::ptr::null_mut();
        }
        (vals, gens)
    }

    /// tls_free - Membebaskan slot TLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS yang akan dilepas.
    ///
    /// # Returns
    /// `true` jika slot valid dan berhasil dilepas, `false` selain itu.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_free(&mut self, index: u32) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return false;
        }
        self.tls_allocated_mask &= !(1u64 << idx);
        if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
            *slot = 0;
        }
        if let Some(ptr_slot) = self.tls_ptrs.get_mut(idx) {
            *ptr_slot = core::ptr::null_mut();
        }
        true
    }
}

fn ring_push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = out.len().saturating_sub(*pos);
    let count = avail.min(src.len());
    if count > 0 {
        out[*pos..*pos + count].copy_from_slice(&src[..count]);
        *pos += count;
    }
}

fn ring_push_hex_u64(out: &mut [u8], pos: &mut usize, mut value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [0u8; 16];
    let mut len = 0usize;
    if value == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while value != 0 && len < 16 {
            let nibble = usize::try_from(value & 0xF).unwrap_or(0);
            digits[len] = HEX[nibble];
            len += 1;
            value >>= 4;
        }
    }
    while len > 0 {
        len -= 1;
        ring_push_bytes(out, pos, &digits[len..len + 1]);
    }
}

impl Drop for ThreadContext {
    fn drop(&mut self) {
        self.reset_gs();
        let allocator = MmapAllocator::new();
        for slot in &mut self.static_tls_blocks {
            if let Some(block) = slot.take()
                && let Ok(layout) = Layout::from_size_align(block.size, 16)
            {
                // SAFETY: Setiap blok dialokasikan lewat `MmapAllocator` dengan alignment 16.
                unsafe { allocator.dealloc(block.ptr.as_ptr(), layout) };
            }
        }
        if let Some(tls_array_len) =
            NonZeroUsize::new(MAX_STATIC_TLS_SLOTS * core::mem::size_of::<u64>())
        {
            let _ = sys_munmap(self.static_tls_array_mapping, tls_array_len);
        }
        if let Some(teb_len) = NonZeroUsize::new(TEB_PAGE_SIZE) {
            let _ = sys_munmap(self.teb_mapping, teb_len);
        }
        if self.owns_peb
            && let Some(peb_len) = NonZeroUsize::new(PEB_PAGE_SIZE)
        {
            let _ = sys_munmap(self.peb_mapping, peb_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teb_field_offsets_match_windows_x64_abi() {
        let ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let teb = ctx.teb();
        let expected_self = u64::try_from(core::ptr::from_ref(teb).addr()).unwrap_or(0);
        assert_eq!(teb.self_pointer, expected_self);
        assert_eq!(teb.stack_base, 0x7FFF_1000);
        assert_eq!(teb.stack_limit, 0x7FFF_0000);
        assert_ne!(teb.process_environment_block, 0);
        assert!(teb.process_id > 0);
        assert!(teb.thread_id > 0);
    }

    #[test]
    fn thread_context_tls_alloc_set_get_free_and_exhaustion() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        for expected in 0u32..64 {
            assert_eq!(ctx.tls_alloc(), Some(expected));
        }
        assert_eq!(ctx.tls_alloc(), None);

        assert!(ctx.tls_set_value(5, 0xCAFE_BABE));
        assert_eq!(ctx.tls_get_value(5), Some(0xCAFE_BABE));
        assert!(ctx.tls_free(5));
        assert_eq!(ctx.tls_get_value(5), None);
        assert!(!ctx.tls_free(5));
        assert_eq!(ctx.tls_alloc(), Some(5));
        assert_eq!(ctx.tls_get_value(5), Some(0));
    }

    #[test]
    fn thread_context_tls_preserves_pointer_provenance() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let mut value: u64 = 0x1122_3344_5566_7788;
        let ptr = core::ptr::from_mut(&mut value).cast::<u8>();
        let index = match ctx.tls_alloc() {
            Some(idx) => idx,
            None => panic!("expected TLS slot"),
        };
        assert!(ctx.tls_set_ptr(index, ptr));
        let restored = ctx.tls_get_ptr(index);
        assert_eq!(restored, Some(ptr));
        if let Some(p) = restored {
            // SAFETY: `p` mempertahankan provenance asli dari `value` yang masih hidup di stack.
            let read_back = unsafe { p.cast::<u64>().read() };
            assert_eq!(read_back, 0x1122_3344_5566_7788);
        }
    }

    #[test]
    fn thread_context_install_and_reset_gs_updates_flag() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        assert!(!ctx.is_gs_installed());
        assert_eq!(ctx.install_gs(), Ok(()));
        assert!(ctx.is_gs_installed());
        ctx.reset_gs();
        assert!(!ctx.is_gs_installed());
    }

    #[test]
    fn thread_context_static_tls_materializes_template_and_zero_fill_at_gs_58() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let template = [0x11u8, 0x22, 0x33, 0x44];
        let block = match ctx.allocate_static_tls_block(0, &template, 8) {
            Ok(ptr) => ptr,
            Err(err) => panic!("expected static TLS block: {err:?}"),
        };
        assert_ne!(ctx.teb().thread_local_storage_pointer, 0);
        // SAFETY: `block` valid sepanjang `4 + 8 = 12` byte.
        unsafe {
            assert_eq!(core::slice::from_raw_parts(block.as_ptr(), 4), &template);
            assert_eq!(
                core::slice::from_raw_parts(block.byte_add(4).as_ptr(), 8),
                &[0u8; 8]
            );
        }
    }

    #[test]
    fn thread_context_fls_alloc_set_get_and_free_invokes_destructor() {
        use core::sync::atomic::{AtomicU32, Ordering};
        static DESTRUCTOR_HIT: AtomicU32 = AtomicU32::new(0);
        extern "win64" fn on_destroy(ptr: *mut u8) {
            if !ptr.is_null() {
                DESTRUCTOR_HIT.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let Some(index) = ctx.fls_alloc(Some(on_destroy)) else {
            panic!("expected FLS slot");
        };
        let mut sentinel: u32 = 77;
        let ptr = core::ptr::from_mut(&mut sentinel).cast::<u8>();
        assert!(ctx.fls_set_value(index, ptr));
        assert_eq!(ctx.fls_get_value(index), Some(ptr));
        assert!(ctx.fls_free(index));
        assert_eq!(DESTRUCTOR_HIT.load(Ordering::SeqCst), 1);
        assert_eq!(ctx.fls_get_value(index), None);
    }

    #[test]
    fn thread_context_exposes_self_via_gs_0x30_and_asserts_tls_0x58_offset() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(self_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        // SAFETY: `install_gs()` baru berhasil dan `ctx` masih hidup di stack.
        let found = unsafe { ThreadContext::current_thread_context() };
        assert_eq!(found, Some(self_ptr));
        ctx.clear_host_context_ptr();
        ctx.reset_gs();
        assert_eq!(ctx.peb_image_base(), 0x1_4000_0000);
        assert_ne!(ctx.static_tls_array_ptr(), 0);
    }

    #[test]
    fn peb_exposes_non_null_process_parameters_at_offset_0x20() {
        let ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        // SAFETY: `peb_mapping` berukuran 4096 byte dan valid selama `ctx` hidup.
        unsafe {
            let peb_ptr = ctx.peb_mapping.as_ptr();
            let params_addr = peb_ptr.add(0x20).cast::<u64>().read_unaligned();
            assert_ne!(params_addr, 0, "PEB->ProcessParameters (+0x20) must be non-null");
            let params_ptr =
                core::ptr::with_exposed_provenance::<u8>(usize::try_from(params_addr).unwrap_or(0));
            let flags = params_ptr.add(0x08).cast::<u32>().read_unaligned();
            assert_eq!(flags, 0);
        }
    }

    #[test]
    fn thread_context_try_populate_static_tls_slot_populates_empty_and_preserves_existing() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let existing_tpl = [0x11u8, 0x22, 0x33, 0x44];
        let existing_block = match ctx.allocate_static_tls_block(0, &existing_tpl, 4) {
            Ok(p) => p,
            Err(err) => panic!("slot 0 alloc failed: {err:?}"),
        };
        let arr_ptr = ctx.static_tls_array_ptr();

        // SAFETY: `ctx` masih hidup di stack selama test berlangsung.
        unsafe {
            assert!(
                ThreadContext::try_populate_static_tls_slot(arr_ptr, 0, &[0x99; 4], 0)
                    .ok()
                    .flatten()
                    .is_none(),
                "already-populated slot 0 must not be overwritten"
            );
            assert_eq!(*existing_block.as_ptr(), 0x11);

            let new_tpl = [0xAAu8, 0xBB, 0xCC, 0xDD];
            let created = match ThreadContext::try_populate_static_tls_slot(arr_ptr, 7, &new_tpl, 0x100) {
                Ok(Some(pair)) => pair,
                other => panic!("expected slot 7 population, got {other:?}"),
            };
            let slot7_addr = ctx
                .static_tls_array_mapping
                .cast::<u64>()
                .as_ptr()
                .add(7)
                .read_volatile();
            assert_eq!(slot7_addr, u64::try_from(created.0.as_ptr().addr()).unwrap_or(0));
            assert_eq!(core::slice::from_raw_parts(created.0.as_ptr(), 4), &new_tpl);
            assert_eq!(*created.0.as_ptr().add(0xD0), 0);

            // Cleanup propagated test block
            if let Ok(layout) = Layout::from_size_align(created.1, 16) {
                MmapAllocator::new().dealloc(created.0.as_ptr(), layout);
            }

            // Boundary: slot out of range must return Err
            assert!(
                ThreadContext::try_populate_static_tls_slot(
                    arr_ptr,
                    u32::try_from(MAX_STATIC_TLS_SLOTS).unwrap_or(64),
                    &[],
                    0
                )
                .is_err()
            );
        }
    }

    #[test]
    fn peb_exposes_valid_ldr_data_os_version_and_updates_image_base() {
        let mut ctx = match ThreadContext::allocate(0, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        ctx.set_peb_image_base(0x1_8000_0000);
        assert_eq!(ctx.peb_image_base(), 0x1_8000_0000);
        // SAFETY: `peb_mapping` berukuran 4096 byte dan valid selama `ctx` hidup.
        unsafe {
            let peb_ptr = ctx.peb_mapping.as_ptr();
            let ldr_addr = peb_ptr.add(0x18).cast::<u64>().read_unaligned();
            assert_ne!(ldr_addr, 0, "PEB->Ldr (+0x18) must be non-null");
            let ldr_ptr =
                core::ptr::with_exposed_provenance::<u8>(usize::try_from(ldr_addr).unwrap_or(0));
            assert_eq!(ldr_ptr.cast::<u32>().read_unaligned(), 0x58);
            assert_eq!(ldr_ptr.add(0x04).read(), 1);
            // Ketiga list head harus menunjuk diri sendiri (kosong & valid) dan EntryInProgress == 0.
            for list_off in [0x10usize, 0x20, 0x30] {
                let expected = ldr_addr + u64::try_from(list_off).unwrap_or(0);
                assert_eq!(ldr_ptr.add(list_off).cast::<u64>().read_unaligned(), expected);
                assert_eq!(ldr_ptr.add(list_off + 8).cast::<u64>().read_unaligned(), expected);
            }
            assert_eq!(ldr_ptr.add(0x40).cast::<u64>().read_unaligned(), 0);
            // Field OS Windows 10 x64 dan jumlah prosesor pada PEB.
            assert_eq!(peb_ptr.add(0xB8).cast::<u32>().read_unaligned(), 8);
            assert_eq!(peb_ptr.add(0x118).cast::<u32>().read_unaligned(), 10);
            assert_eq!(peb_ptr.add(0x11C).cast::<u32>().read_unaligned(), 0);
            assert_eq!(peb_ptr.add(0x120).cast::<u16>().read_unaligned(), 19045);
            assert_eq!(peb_ptr.add(0x124).cast::<u32>().read_unaligned(), 2);
        }
    }

    #[test]
    fn thread_context_call_ring_records_wraps_and_formats_safely() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let mut buf = [0u8; 2048];
        // Ring kosong tidak menulis entri apa pun.
        assert_eq!(ctx.format_call_ring_into(&mut buf), 0);

        // Rekam 35 panggilan (melebihi kapasitas 32) untuk menguji wrap-around.
        for i in 0u64..35 {
            if i == 0 {
                ctx.record_api_call("kernel32.dll", "FirstEvictedCall", 0xAA);
            } else if i == 34 {
                ctx.record_api_call("ntdll.dll", "LastRecordedCall", 0xBEEF);
            } else {
                ctx.record_api_call("kernel32.dll", "MidCall", i);
            }
        }
        let written = ctx.format_call_ring_into(&mut buf);
        let text = core::str::from_utf8(&buf[..written]).unwrap_or("");
        assert!(text.contains("ntdll.dll!LastRecordedCall -> 0xbeef"), "got: {text}");
        assert!(!text.contains("FirstEvictedCall"), "oldest entry must be evicted: {text}");

        // Boundary: buffer kecil tidak boleh panic.
        let mut tiny = [0u8; 16];
        let tiny_n = ctx.format_call_ring_into(&mut tiny);
        assert!(tiny_n <= 16);
    }

    #[test]
    fn thread_context_exception_dispatch_stack_pushes_bridges_above_and_prunes() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let outer = windows_runtime::core::unwind::X64Context {
            rsp: 0x7000_4000,
            rip: 0x1_4000_1111,
            ..windows_runtime::core::unwind::X64Context::default()
        };
        let inner = windows_runtime::core::unwind::X64Context {
            rsp: 0x7000_2000,
            rip: 0x1_4000_2222,
            ..windows_runtime::core::unwind::X64Context::default()
        };
        assert!(ctx.push_exception_dispatch_context(outer));
        assert!(ctx.push_exception_dispatch_context(inner));
        // Menjembatani di atas RSP=0x7000_3000 harus melewati `inner` (0x2000) dan menemukan `outer` (0x4000).
        let bridged = ctx.pop_exception_dispatch_context_above(0x7000_3000);
        assert_eq!(bridged.map(|c| c.rip), Some(0x1_4000_1111));
        assert!(ctx.pop_exception_dispatch_context_above(0x7000_1000).is_none());

        // Uji kapasitas maksimum 8 slot dan pruning konteks basi.
        for idx in 0u64..8 {
            let item = windows_runtime::core::unwind::X64Context {
                rsp: 0x7000_1000 + (8 - idx) * 0x100,
                rip: 0x1_4000_0000 + idx,
                ..windows_runtime::core::unwind::X64Context::default()
            };
            assert!(ctx.push_exception_dispatch_context(item));
        }
        assert!(!ctx.push_exception_dispatch_context(outer));
        ctx.prune_exception_dispatch_contexts_below(0x7000_1600);
        let remaining = ctx.pop_exception_dispatch_context();
        assert_eq!(remaining.map(|c| c.rsp), Some(0x7000_1700));
    }

    #[test]
    fn thread_context_fast_current_tid_and_rdgsbase_match_os_tid() {
        let os_tid = crate::platform::syscall::sys_gettid();
        // Tanpa GS terpasang, fallback `fast_current_tid` tetap mengembalikan TID OS yang benar.
        assert_eq!(ThreadContext::fast_current_tid(), os_tid);

        let Ok(mut ctx) = ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) else {
            panic!("expected TEB/PEB allocation");
        };
        let self_ptr = core::ptr::from_mut(&mut ctx);
        ctx.set_host_context_ptr(self_ptr);
        assert_eq!(ctx.install_gs(), Ok(()));
        assert_eq!(ctx.teb().thread_id, u64::from(os_tid));
        assert_eq!(ThreadContext::fast_current_tid(), os_tid);
        // SAFETY: `GS` baru dipasang pada thread tes ini.
        assert_eq!(unsafe { ThreadContext::current_thread_context() }, Some(self_ptr));
        ctx.clear_host_context_ptr();
        ctx.reset_gs();
    }
}
