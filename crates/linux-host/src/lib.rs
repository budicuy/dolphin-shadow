// Copyright (c) budicuy by dolphin developer 2026
//! Host runtime Linux x86-64 murni `no_std`: raw syscall, allocator `mmap`, dan `/dev/ntsync`.

#![no_std]

#[cfg(test)]
#[global_allocator]
static TEST_MMAP_ALLOCATOR: platform::allocator::MmapAllocator =
    platform::allocator::MmapAllocator::new();

pub mod debug;
pub mod platform;
pub mod runtime;
pub mod win32;
pub mod ipc;

use portable_executable::PortableExecutableError;

pub use platform::allocator::MmapAllocator;
pub use debug::crash::{CrashAltStackGuard, install_current_thread_sigaltstack};
pub use platform::filesystem::{DirectoryEntryInfo, DirectoryEntryKind, HostFilesystem};
pub use runtime::image_loader::{
    BuiltinRegistration, RunnerOptions, SymbolTraceMode, inspect_executable,
    inspect_executable_with_registry, load_and_run_executable, load_and_run_executable_filtered,
    load_and_run_executable_with_options,
};
pub use runtime::module_loader::{DllCallReason, ModuleLoader};
pub use platform::ntsync_device::LinuxNtSyncDevice;
pub use runtime::process_manager::{
    ChildExitShared, ModuleEntry32WLayout, ProcessEntry32WLayout, ProcessInformationLayout,
    ProcessManager, ProcessSnapshotItem, ProcessSpawnRequest, ProcessSpawner,
    STILL_ACTIVE_EXIT_CODE, SYNTHETIC_PARENT_PID, SpawnedProcessInfo, StartupInfoWLayout,
    SystemProcessInformationLayout, ThreadEntry32Layout, UnicodeStringLayout,
};
pub use platform::seh_host::{
    EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_MAXIMUM_PARAMETERS,
    ExceptionPointers, ExceptionRecord, VectoredExceptionHandlerFn, VectoredHandlerOrder,
    VectoredHandlerTable, dispatch_vectored_handlers,
};
pub use runtime::sync_primitives::{
    ConditionVariableLayout, CriticalSectionLayout, FutexLock, FutexLockGuard, LockMode,
    SrwLockLayout,
};
pub use platform::syscall::{Errno, FileDescriptor};
pub use runtime::thread::{
    ActiveProcessPebGuard, BootstrapExit, GuestThreadStart, ProcessPeb, RAW_CLONE_SPAWNER,
    RawCloneSpawner, STILL_ACTIVE, SpawnedThreadHandle, ThreadControlBlock, ThreadJoinFn,
    ThreadLaunchRequest, ThreadManager, ThreadSpawner, active_peb_addr,
    active_peb_image_path_utf16, destroy_unused_child_bootstrap, prepare_child_bootstrap,
    run_child_bootstrap_and_return, update_active_current_directory,
};
pub use win32::kernel32::{
    close_win32_event_handle, dup_win32_event_handle, finalize_thread_exit_without_os_exit,
    set_last_error_code, signal_win32_event, trace_named_call, win64_heap_alloc, win64_heap_free,
    win64_heap_realloc,
};
pub use win32::ws2_32::{
    BUILTIN_WS2_32_HANDLE, DnsAddressRecord, DnsResolver, resolve_ws2_32_symbol,
    set_block_first_req_enabled, set_dns_resolver,
};
pub use win32::crypt32::{CryptoProvider, CryptoProviderError, set_crypto_provider};
pub use win32::misc::{
    BUILTIN_AVRT_HANDLE, BUILTIN_MFPLAT_HANDLE, BUILTIN_PROPSYS_HANDLE, BUILTIN_PSAPI_HANDLE,
    BUILTIN_RPCRT4_HANDLE,
};
pub use win32::crypt32::{
    BUILTIN_CRYPT32_HANDLE, BUILTIN_WINTRUST_HANDLE, CryptoVerifier, load_system_ca_der_certs,
    resolve_crypt32_symbol, resolve_wintrust_symbol, set_crypto_verifier,
    set_stub_wintrust_enabled,
};
pub use windows_runtime::core::compat_config::{
    CompatOptions, DriverMode, PrefixMode, parse_drive_spec, parse_driver_mode,
};
pub use windows_runtime::core::fmt_buf::{StackBytes, StackLineBuf};
pub use windows_runtime::core::path::{DriveLetter, DriveMap};
pub use windows_runtime::symbols::SymbolRegistry;
pub use windows_runtime::core::trace_filter::{LoaderTraceMode, TraceFilter};

/// HostError - Kesalahan pada lapisan host Linux x86-64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// Perangkat `/dev/ntsync` tidak tersedia atau gagal dibuka (tanpa fallback).
    NtSyncUnavailable(Errno),
    /// Syscall Linux mengembalikan kode error `errno`.
    SyscallFailed(Errno),
    /// Berkas PE32+ gagal di-parse atau divalidasi.
    PortableExecutable(PortableExecutableError),
    /// Kesalahan I/O atau format tingkat host.
    IoError(&'static str),
    /// Tabel stub trap simbol hilang meluap atau gagal dialokasikan.
    TrapTableOverflow,
}

impl From<PortableExecutableError> for HostError {
    fn from(value: PortableExecutableError) -> Self {
        Self::PortableExecutable(value)
    }
}

/// resolve_active_existing_path - Menerjemahkan path Windows ke path host Linux null-terminated menggunakan `HostFilesystem` aktif.
pub fn resolve_active_existing_path(windows_path: &str) -> Option<smallvec::SmallVec<[u8; 256]>> {
    runtime::state::with_active_runtime(|state| {
        state
            .module_loader
            .filesystem()
            .resolve_existing_path(windows_path)
            .ok()
    })
    .flatten()
}
