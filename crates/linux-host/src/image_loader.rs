// Copyright (c) budicuy by dolphin developer 2026
//! Entry `inspect_executable` dan `load_and_run_executable` berbasis `ModuleLoader` multi-DLL.

use core::arch::asm;
use portable_executable::PortableExecutable;
use smallvec::SmallVec;
use windows_runtime::diagnostics::format_inspect_report;
use windows_runtime::symbol_registry::SymbolRegistry;

use crate::HostError;
use crate::filesystem::HostFilesystem;
use crate::module_loader::ModuleLoader;
use crate::msvcrt_api::resolve_msvcrt_symbol;
use crate::ntsync_device::LinuxNtSyncDevice;
use crate::sync_primitives::FutexLock;
use crate::syscall::{FileDescriptor, sys_write};
use crate::thread_context::ThreadContext;
use crate::trap_thunk::TrapTable;
use crate::win64_api::{
    ActiveRuntimeGuard, BUILTIN_KERNEL32_HANDLE, BUILTIN_MSVCRT_HANDLE, RuntimeState,
    common_trap_stub_address, resolve_kernel32_symbol,
};

/// SymbolTraceMode - Pilihan pelacakan panggilan API Win64 (menggantikan parameter `bool`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolTraceMode {
    /// Tidak mencetak baris `[CALL]` saat API Win64 dipanggil.
    Disabled,
    /// Mencetak `[CALL] <dll>!<simbol> -> 0x<hasil>` ke `stderr`.
    Enabled,
}

struct ReportBuffer {
    bytes: SmallVec<[u8; 1024]>,
}

impl ReportBuffer {
    fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }
}

impl core::fmt::Write for ReportBuffer {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// inspect_executable - Mem-parse PE32+, mengaudit seluruh impor, dan menulis laporan ke `out_fd`.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `out_fd`: File descriptor tujuan laporan (umumnya `FileDescriptor::STANDARD_OUTPUT`).
///
/// # Returns
/// `Ok(())` bila inspeksi dan penulisan laporan berhasil.
///
/// # Errors
/// Mengembalikan `HostError::PortableExecutable` bila berkas bukan PE32+ valid,
/// atau `HostError::SyscallFailed` bila penulisan output gagal.
///
/// # Context
/// Operasi statis murni: tidak memetakan memori eksekusi dan tidak membuka `/dev/ntsync`.
pub fn inspect_executable(pe_bytes: &[u8], out_fd: FileDescriptor) -> Result<(), HostError> {
    let executable = PortableExecutable::parse(pe_bytes)?;
    executable.validate_image_layout()?;
    let imports = executable.parse_imports()?;
    let report = SymbolRegistry::wave_one_b().audit_imports(&imports);

    let mut buffer = ReportBuffer::new();
    format_inspect_report(&mut buffer, &executable, &report)
        .map_err(|_| HostError::IoError("failed to format inspect report"))?;

    let mut offset = 0usize;
    while offset < buffer.bytes.len() {
        let tail = buffer
            .bytes
            .get(offset..)
            .ok_or(HostError::IoError("report buffer slice error"))?;
        let written = sys_write(out_fd, tail).map_err(HostError::SyscallFailed)?;
        if written == 0 {
            return Err(HostError::IoError("short write emitting inspect report"));
        }
        offset = offset
            .checked_add(written)
            .ok_or(HostError::IoError("report write offset overflow"))?;
    }
    Ok(())
}

/// load_and_run_executable - Memetakan `.exe`, memuat DLL dependensi, menjalankan TLS & entry point.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `prefix_dir`: Direktori root Linux untuk translasi path `C:\...` & pencarian `.dll`.
/// - `trace_mode`: Mengaktifkan atau menonaktifkan jejak `[CALL]` pada `stderr`.
///
/// # Returns
/// Exit code `i32` yang dikembalikan entry point (bila tidak memanggil `ExitProcess`).
///
/// # Errors
/// Mengembalikan `HostError::NtSyncUnavailable` bila `/dev/ntsync` tidak tersedia,
/// atau varian `HostError` lain bila pemetaan/validasi gagal.
///
/// # Context
/// Wajib berjalan pada Linux x86-64 dengan `/dev/ntsync` aktif; tidak ada fallback Fsync/Esync.
pub fn load_and_run_executable(
    pe_bytes: &[u8],
    prefix_dir: &[u8],
    trace_mode: SymbolTraceMode,
) -> Result<i32, HostError> {
    let ntsync = LinuxNtSyncDevice::open()?;
    let common_trap = common_trap_stub_address();
    let trap_table = TrapTable::build(SmallVec::new(), common_trap)?;

    let mut loader = ModuleLoader::new(HostFilesystem::new(prefix_dir), common_trap);
    loader
        .builtins_mut()
        .register("kernel32.dll", BUILTIN_KERNEL32_HANDLE, resolve_kernel32_symbol);
    loader
        .builtins_mut()
        .register("msvcrt.dll", BUILTIN_MSVCRT_HANDLE, resolve_msvcrt_symbol);

    let current_rsp: u64;
    // SAFETY: Membaca register `rsp` aktif tanpa efek samping untuk menginisialisasi `TEB.StackBase`.
    unsafe {
        asm!("mov {}, rsp", out(reg) current_rsp, options(nomem, nostack, preserves_flags));
    }
    let stack_limit = current_rsp.saturating_sub(0x0010_0000);
    let mut thread_context = ThreadContext::allocate(0, current_rsp, stack_limit)?;
    thread_context.install_gs()?;

    let runtime_lock = FutexLock::new(RuntimeState::new(
        ntsync,
        thread_context,
        trap_table,
        loader,
        trace_mode,
    ));
    runtime_lock.lock().install_main_host_context_ptr();
    let _runtime_guard = ActiveRuntimeGuard::install(&runtime_lock);

    let (main_handle, entry_va, pending_callbacks) = {
        let mut guard = runtime_lock.lock();
        let RuntimeState {
            module_loader,
            thread_context,
            ..
        } = &mut *guard;
        let loaded = module_loader.load_executable_bytes(pe_bytes, "app.exe", thread_context)?;
        guard.set_main_module(loaded.0);
        loaded
    };
    let _ = main_handle;
    crate::module_loader::execute_pending_callbacks(&pending_callbacks);

    let entry_addr = usize::try_from(entry_va.as_u64())
        .map_err(|_| HostError::IoError("entry point exceeds address space"))?;
    let entry_ptr = core::ptr::with_exposed_provenance::<()>(entry_addr);
    // SAFETY: `entry_ptr` berada di `.text` berizin `PROT_EXEC`, `GS` sudah menunjuk `HostTebPage`,
    // `gs:[0x58]` sudah teralokasi, dan seluruh IAT telah ditambal.
    let entry_fn: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(entry_ptr) };
    let exit_code = entry_fn();

    let (detach_callbacks, (fls_callbacks, fls_count)) = {
        let mut guard = runtime_lock.lock();
        (
            guard.module_loader.take_detach_callbacks(),
            guard.thread_context.take_all_fls_destructors(),
        )
    };
    crate::module_loader::execute_pending_callbacks(&detach_callbacks);
    for (callback, value) in fls_callbacks.into_iter().take(fls_count) {
        if let Some(func) = callback {
            func(value);
        }
    }
    runtime_lock.lock().thread_context.clear_host_context_ptr();
    Ok(i32::from_ne_bytes(exit_code.to_ne_bytes()))
}
