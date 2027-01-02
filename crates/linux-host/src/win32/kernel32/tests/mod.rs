// Copyright (c) budicuy by dolphin developer 2026
//! Kumpulan unit test subsistem `kernel32.dll`.

extern crate alloc;

pub(crate) use crate::platform::filesystem::HostFilesystem;
pub(crate) use crate::platform::ntsync_device::LinuxNtSyncDevice;
pub(crate) use crate::platform::seh_host::{EXCEPTION_MAXIMUM_PARAMETERS, ExceptionRecord};
pub(crate) use crate::platform::syscall::{
    AT_REMOVEDIR, Errno, FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE,
    sys_close, sys_gettid, sys_mmap, sys_munmap, sys_unlinkat,
};
pub(crate) use crate::platform::trap_thunk::TrapTable;
pub(crate) use crate::runtime::image_loader::SymbolTraceMode;
pub(crate) use crate::runtime::module_loader::ModuleLoader;
pub(crate) use crate::debug::crash_format::exit_stack_slot_in_bounds;
pub(crate) use crate::debug::trace::{format_load_miss, format_proc_miss, loader_trace_enabled};
pub(crate) use crate::runtime::state::{ACTIVE_RUNTIME_TEST_LOCK, ProcessFlsTable, RuntimeState};
pub(crate) use crate::runtime::sync_primitives::{CriticalSectionLayout, FutexLock};
pub(crate) use crate::runtime::thread::{ThreadContext, ThreadControlBlock};
pub(crate) use core::num::NonZeroUsize;
pub(crate) use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
pub(crate) use crate::runtime::process_heap::ProcessHeapPool;
pub(crate) use portable_executable::{RuntimeFunction, SymbolLookup, VirtualAddress};
pub(crate) use smallvec::SmallVec;
pub(crate) use windows_runtime::core::handle_table::HandleEntry;
pub(crate) use windows_runtime::core::nt_types::{Handle, ModuleHandle, ThreadId, WAIT_OBJECT_0};
pub(crate) use windows_runtime::core::unicode::utf8_to_utf16le;
pub(crate) use windows_runtime::core::unwind::{CONTEXT_FULL, X64Context};
pub(crate) use windows_runtime::core::virtual_memory::MemoryBasicInformation;
pub(crate) use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncWaitOutcome,
};
pub(crate) use windows_runtime::symbols::{CRT_CORE_SYMBOLS, SymbolRegistry};
pub(crate) use alloc::vec::Vec;
pub(crate) use super::*;

pub(crate) mod core_api;
mod compat;
mod ext_core;
mod ext_io;
mod iocp_timer;
mod runtime;

pub(crate) use self::core_api::{make_test_state, make_test_state_for_sibling};
mod ext_io_sync;
mod runtime_compat;
