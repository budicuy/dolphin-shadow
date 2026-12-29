// Copyright (c) budicuy by dolphin developer 2026
//! Host runtime Linux x86-64 murni `no_std`: raw syscall, allocator `mmap`, dan `/dev/ntsync`.

#![no_std]

pub mod allocator;
pub mod cef_os_wave5b;
pub mod cef_thin_modules_wave5b;
pub mod crash_handler;
pub mod crt_wave5a;
pub mod crypto_provider;
pub mod crypto_wintrust_api;
pub mod dwrite_com;
pub mod dxvk_support_api;
pub mod filesystem;
pub mod hid_hook;
pub mod image_loader;
pub mod ipc_handle_passing;
pub mod ipc_namespace;
pub(crate) mod job_object;
pub mod iocp_threadpool_api;
pub mod kernel32_wave3a;
mod kernel32_wave3a_stubs;
pub mod media_stubs_wave3b;
pub mod module_loader;
pub mod msvcrt_api;
pub mod ntsync_device;
pub mod os_builtins_wave3a;
pub mod os_wave5a;
pub mod process_heap;
pub mod process_manager;
pub mod scm_device_api;
pub mod seh_host;
pub mod sync_primitives;
pub mod syscall;
pub mod thread_context;
pub mod thread_manager;
pub mod thread_suspend;
pub mod thin_modules_wave4c;
pub mod token_crypto_wave5c;
pub mod traced_stub;
pub mod trap_thunk;
pub mod truetype;
pub mod win64_api;
pub mod ws2_32_api;

use portable_executable::PortableExecutableError;

pub use allocator::MmapAllocator;
pub use crash_handler::{CrashAltStackGuard, install_current_thread_sigaltstack};
pub use filesystem::{DirectoryEntryInfo, DirectoryEntryKind, HostFilesystem};
pub use image_loader::{
    BuiltinRegistration, RunnerOptions, SymbolTraceMode, inspect_executable,
    inspect_executable_with_registry, load_and_run_executable, load_and_run_executable_filtered,
    load_and_run_executable_with_options,
};
pub use module_loader::{DllCallReason, ModuleLoader};
pub use ntsync_device::LinuxNtSyncDevice;
pub use process_manager::{
    ChildExitShared, ModuleEntry32WLayout, ProcessEntry32WLayout, ProcessInformationLayout,
    ProcessManager, ProcessSnapshotItem, ProcessSpawnRequest, ProcessSpawner,
    STILL_ACTIVE_EXIT_CODE, SYNTHETIC_PARENT_PID, SpawnedProcessInfo, StartupInfoWLayout,
    SystemProcessInformationLayout, ThreadEntry32Layout, UnicodeStringLayout,
};
pub use seh_host::{
    EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_MAXIMUM_PARAMETERS,
    ExceptionPointers, ExceptionRecord, VectoredExceptionHandlerFn, VectoredHandlerOrder,
    VectoredHandlerTable, dispatch_vectored_handlers,
};
pub use sync_primitives::{
    ConditionVariableLayout, CriticalSectionLayout, FutexLock, FutexLockGuard, LockMode,
    SrwLockLayout,
};
pub use syscall::{Errno, FileDescriptor};
pub use thread_manager::{
    BootstrapExit, GuestThreadStart, RAW_CLONE_SPAWNER, RawCloneSpawner, STILL_ACTIVE,
    SpawnedThreadHandle, ThreadControlBlock, ThreadJoinFn, ThreadLaunchRequest, ThreadManager,
    ThreadSpawner, destroy_unused_child_bootstrap, prepare_child_bootstrap,
    run_child_bootstrap_and_return,
};
pub use win64_api::{
    close_win32_event_handle, dup_win32_event_handle, finalize_thread_exit_without_os_exit,
    set_last_error_code, signal_win32_event, trace_named_call, win64_heap_alloc, win64_heap_free,
};
pub use ws2_32_api::{
    BUILTIN_WS2_32_HANDLE, DnsAddressRecord, DnsResolver, resolve_ws2_32_symbol,
    set_block_first_req_enabled, set_dns_resolver,
};
pub use crypto_provider::{CryptoProvider, CryptoProviderError, set_crypto_provider};
pub use thin_modules_wave4c::{
    BUILTIN_AVRT_HANDLE, BUILTIN_MFPLAT_HANDLE, BUILTIN_PROPSYS_HANDLE, BUILTIN_PSAPI_HANDLE,
    BUILTIN_RPCRT4_HANDLE,
};
pub use crypto_wintrust_api::{
    BUILTIN_CRYPT32_HANDLE, BUILTIN_WINTRUST_HANDLE, CryptoVerifier, load_system_ca_der_certs,
    resolve_crypt32_symbol, resolve_wintrust_symbol, set_crypto_verifier,
    set_stub_wintrust_enabled,
};
pub use windows_runtime::core::compat_config::{
    CompatOptions, DriverMode, PrefixMode, parse_drive_spec, parse_driver_mode,
};
pub use windows_runtime::core::path::{DriveLetter, DriveMap};
pub use windows_runtime::symbol_registry::SymbolRegistry;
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
