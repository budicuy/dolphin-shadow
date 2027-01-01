// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen `ThreadContext`: alokasi `HostTebPage`, instalasi `GS`, call ring, dan stack SEH.

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};
use windows_runtime::MAX_STATIC_TLS_SLOTS;
use windows_runtime::core::unwind::X64Context;

use crate::HostError;
use crate::platform::allocator::MmapAllocator;
use crate::platform::syscall::{
    ARCH_SET_GS, FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE,
    sys_arch_prctl, sys_getpid, sys_gettid, sys_mmap, sys_munmap, sys_write,
};
use super::teb_peb::*;
use super::tls_fls::{ring_push_bytes, ring_push_hex_u64};

/// ThreadContext - Kepemilikan memori `TEB`/`PEB`, status `GS`, Static TLS `gs:[0x58]`, TLS, dan FLS.
pub struct ThreadContext {
    pub(super) teb_mapping: NonNull<u8>,
    pub(super) peb_mapping: NonNull<u8>,
    pub(super) static_tls_array_mapping: NonNull<u8>,
    pub(super) static_tls_blocks: [Option<StaticTlsBlock>; MAX_STATIC_TLS_SLOTS],
    pub(super) tls_allocated_mask: u64,
    pub(super) tls_ptrs: [*mut u8; TLS_SLOT_COUNT],
    pub(super) tls_generations: [u32; TLS_SLOT_COUNT],
    pub(super) tls_expansion_mapping: Option<NonNull<TlsExpansionBlock>>,
    pub(super) fls_slots: [FlsSlot; FLS_SLOT_COUNT],
    pub(super) fls_generations: [u32; FLS_SLOT_COUNT],
    pub(super) gs_installed: bool,
    pub(super) sud_installed: bool,
    pub(super) owns_peb: bool,
    pub(super) control_block_ptr: *mut u8,
    pub(super) alt_stack: Option<crate::platform::crash_handler::CrashAltStackGuard>,
    pub(super) call_ring: [ApiCallRecord; CALL_RING_CAPACITY],
    pub(super) call_ring_seq: AtomicUsize,
    pub(super) exception_dispatch_stack: [Option<X64Context>; MAX_EXCEPTION_DISPATCH_DEPTH],
    pub(super) exception_dispatch_depth: usize,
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
            let cpus = crate::platform::hw_info::logical_cpu_count();
            // Field OS versi Windows 10 x64 (10.0.19045, platform VER_PLATFORM_WIN32_NT=2, CPU host nyata).
            peb_raw
                .add(PEB_NUMBER_OF_PROCESSORS_OFFSET)
                .cast::<u32>()
                .write_unaligned(cpus);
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
            (*peb_ptr).subsystem_data = 0;
            (*peb_ptr).process_heap =
                windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0;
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
            tls_expansion_mapping: None,
            fls_slots: [FlsSlot {
                allocated: false,
                value: core::ptr::null_mut(),
                callback: None,
            }; FLS_SLOT_COUNT],
            fls_generations: [0; FLS_SLOT_COUNT],
            gs_installed: false,
            sud_installed: false,
            owns_peb: true,
            control_block_ptr: core::ptr::null_mut(),
            alt_stack: None,
            call_ring: [ApiCallRecord::empty(); CALL_RING_CAPACITY],
            call_ring_seq: AtomicUsize::new(0),
            exception_dispatch_stack: [None; MAX_EXCEPTION_DISPATCH_DEPTH],
            exception_dispatch_depth: 0,
        })
    }

    /// allocate_with_shared_peb - Mengalokasikan `TEB` dan array TLS sambil meminjam halaman `PEB` bersama proses.
    ///
    /// # Parameters
    /// - `peb_addr`: Alamat virtual 64-bit halaman `ProcessPeb` bersama (`owns_peb = false`).
    /// - `stack_base`: Batas atas stack thread.
    /// - `stack_limit`: Batas bawah stack thread.
    ///
    /// # Returns
    /// Instance `ThreadContext` yang menunjuk `PEB` bersama dan tidak meng-`munmap` `PEB` saat `Drop`.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila `mmap` gagal atau `peb_addr == 0`.
    pub fn allocate_with_shared_peb(
        peb_addr: u64,
        stack_base: u64,
        stack_limit: u64,
    ) -> Result<Self, HostError> {
        let peb_usize = usize::try_from(peb_addr)
            .map_err(|_| HostError::IoError("shared PEB address exceeds pointer width"))?;
        let Some(peb_mapping) =
            NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(peb_usize))
        else {
            return Err(HostError::IoError("shared PEB address must be non-null"));
        };
        let Some(teb_len) = NonZeroUsize::new(TEB_PAGE_SIZE) else {
            return Err(HostError::IoError("invalid TEB mapping size"));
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

        let Some(tls_array_len) =
            NonZeroUsize::new(MAX_STATIC_TLS_SLOTS * core::mem::size_of::<u64>())
        else {
            let _ = sys_munmap(teb_mapping, teb_len);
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
                return Err(HostError::SyscallFailed(err));
            }
        };

        let teb_addr = u64::try_from(teb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("TEB address exceeds 64-bit"))?;
        let tls_array_addr = u64::try_from(static_tls_array_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("static TLS array address exceeds 64-bit"))?;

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
            tls_expansion_mapping: None,
            fls_slots: [FlsSlot {
                allocated: false,
                value: core::ptr::null_mut(),
                callback: None,
            }; FLS_SLOT_COUNT],
            fls_generations: [0; FLS_SLOT_COUNT],
            gs_installed: false,
            sud_installed: false,
            owns_peb: false,
            control_block_ptr: core::ptr::null_mut(),
            alt_stack: None,
            call_ring: [ApiCallRecord::empty(); CALL_RING_CAPACITY],
            call_ring_seq: AtomicUsize::new(0),
            exception_dispatch_stack: [None; MAX_EXCEPTION_DISPATCH_DEPTH],
            exception_dispatch_depth: 0,
        })
    }

    /// peb_addr - Mengembalikan alamat virtual 64-bit halaman `PEB` yang terpasang pada `TEB` ini.
    pub fn peb_addr(&self) -> u64 {
        self.teb().process_environment_block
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
            (*page).syscall_dispatch = crate::platform::syscall::SYSCALL_DISPATCH_FILTER_ALLOW;
        }
    }

    /// syscall_dispatch_selector_ptr - Mengembalikan pointer byte selector SUD pada `HostTebPage`.
    pub fn syscall_dispatch_selector_ptr(&mut self) -> *mut u8 {
        self.sud_installed = true;
        // SAFETY: `teb_mapping` berukuran `TEB_PAGE_SIZE >= size_of::<HostTebPage>()`.
        unsafe {
            let page = self.teb_mapping.cast::<HostTebPage>().as_ptr();
            core::ptr::addr_of_mut!((*page).syscall_dispatch)
        }
    }

    /// disable_sud - Menonaktifkan filter SUD pada thread aktif bila sebelumnya dipasang.
    pub fn disable_sud(&mut self) {
        if self.sud_installed {
            self.set_syscall_dispatch_selector(
                crate::platform::syscall::SYSCALL_DISPATCH_FILTER_ALLOW,
            );
            crate::platform::nt_syscall_trap::disable_nt_syscall_trap_for_current_thread();
            self.sud_installed = false;
        }
    }

    /// set_syscall_dispatch_selector - Menyetel byte selector SUD (`0 = ALLOW`, `1 = BLOCK`).
    pub fn set_syscall_dispatch_selector(&mut self, mode: u8) {
        // SAFETY: `teb_mapping` berukuran `TEB_PAGE_SIZE >= size_of::<HostTebPage>()`.
        unsafe {
            let page = self.teb_mapping.cast::<HostTebPage>().as_ptr();
            (*page).syscall_dispatch = mode;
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
        if matches!(
            name,
            "HeapAlloc"
                | "HeapFree"
                | "HeapReAlloc"
                | "HeapSize"
                | "RtlAllocateHeap"
                | "RtlFreeHeap"
                | "FlsGetValue"
                | "FlsSetValue"
                | "TlsGetValue"
                | "TlsSetValue"
                | "GetLastError"
                | "SetLastError"
                | "EnterCriticalSection"
                | "LeaveCriticalSection"
                | "AcquireSRWLockExclusive"
                | "ReleaseSRWLockExclusive"
                | "AcquireSRWLockShared"
                | "ReleaseSRWLockShared"
        ) {
            return;
        }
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

    /// alt_stack_bounds - Mengembalikan rentang `(lo, hi)` `sigaltstack` aktif thread ini.
    pub fn alt_stack_bounds(&self) -> Option<(u64, u64)> {
        if let Some(ref guard) = self.alt_stack {
            Some(guard.bounds())
        } else {
            crate::platform::crash_handler::main_alt_stack_bounds()
        }
    }

    /// pop_exception_dispatch_context_above - Mencari dan mengeluarkan konteks guest dengan `rsp >= min_rsp`.
    ///
    /// # Parameters
    /// - `min_rsp`: Nilai `rsp` frame saat ini yang menabrak batas frame host tanpa `.pdata`.
    ///
    /// # Returns
    /// `Some(X64Context)` dari konteks exception guest di atas `min_rsp`, atau `None`.
    pub fn pop_exception_dispatch_context_above(&mut self, min_rsp: u64) -> Option<X64Context> {
        let on_alt_stack = self
            .alt_stack_bounds()
            .is_some_and(|(lo, hi)| min_rsp >= lo && min_rsp < hi);
        while self.exception_dispatch_depth > 0 {
            self.exception_dispatch_depth -= 1;
            if let Some(ctx) = self.exception_dispatch_stack[self.exception_dispatch_depth].take()
                && (on_alt_stack || ctx.rsp >= min_rsp)
            {
                return Some(ctx);
            }
        }
        None
    }

    /// exception_dispatch_depth - Mengembalikan jumlah konteks exception guest yang sedang aktif.
    pub fn exception_dispatch_depth(&self) -> usize {
        self.exception_dispatch_depth
    }

    /// peek_exception_dispatch_context_above - Membaca konteks guest dengan `rsp >= min_rsp` tanpa memodifikasi tumpukan.
    ///
    /// # Parameters
    /// - `min_rsp`: Nilai `rsp` frame saat ini yang menabrak batas frame host tanpa `.pdata`.
    /// - `cursor`: Kursor mundur dari kedalaman dispatch sebelumnya (diperbarui saat fungsi kembali).
    ///
    /// # Returns
    /// `Some(X64Context)` dari konteks exception guest di atas `min_rsp`, atau `None`.
    pub fn peek_exception_dispatch_context_above(
        &self,
        min_rsp: u64,
        cursor: &mut usize,
    ) -> Option<X64Context> {
        let on_alt_stack = self
            .alt_stack_bounds()
            .is_some_and(|(lo, hi)| min_rsp >= lo && min_rsp < hi);
        while *cursor > 0 {
            *cursor -= 1;
            if let Some(ctx) = self.exception_dispatch_stack[*cursor]
                && (on_alt_stack || ctx.rsp >= min_rsp)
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

    /// get_reserved_for_ole - Membaca pointer `ReservedForOle` (`gs:[0x1758]`) dari TEB thread ini.
    pub fn get_reserved_for_ole(&self) -> u64 {
        self.teb().reserved_for_ole
    }

    /// set_reserved_for_ole - Menyimpan pointer `oletls` ke `ReservedForOle` (`gs:[0x1758]`) pada TEB thread ini.
    pub fn set_reserved_for_ole(&mut self, ptr: u64) {
        self.teb_mut().reserved_for_ole = ptr;
    }

}

impl Drop for ThreadContext {
    fn drop(&mut self) {
        self.disable_sud();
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
        if let Some(exp_map) = self.tls_expansion_mapping.take()
            && let Some(exp_len) = NonZeroUsize::new(TLS_EXPANSION_PAGE_SIZE)
        {
            let _ = sys_munmap(exp_map.cast::<u8>(), exp_len);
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

