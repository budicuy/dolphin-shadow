// Copyright (c) budicuy by dolphin developer 2026
//! Host runtime Linux x86-64 murni `no_std`: raw syscall, allocator `mmap`, dan `/dev/ntsync`.

#![no_std]

pub mod allocator;
pub mod crash_handler;
pub mod dxvk_support_api;
pub mod filesystem;
pub mod image_loader;
pub mod module_loader;
pub mod msvcrt_api;
pub mod ntsync_device;
pub mod seh_host;
pub mod sync_primitives;
pub mod syscall;
pub mod thread_context;
pub mod thread_manager;
pub mod trap_thunk;
pub mod win64_api;

use portable_executable::PortableExecutableError;

pub use allocator::MmapAllocator;
pub use filesystem::HostFilesystem;
pub use image_loader::{
    SymbolTraceMode, inspect_executable, load_and_run_executable, load_and_run_executable_filtered,
};
pub use module_loader::{DllCallReason, ModuleLoader};
pub use ntsync_device::LinuxNtSyncDevice;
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
pub use thread_manager::{GuestThreadStart, STILL_ACTIVE, ThreadControlBlock, ThreadManager};
pub use windows_runtime::trace_filter::TraceFilter;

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
