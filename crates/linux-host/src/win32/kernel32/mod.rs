// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem `kernel32.dll`: memori, file, proses/thread, sinkronisasi NTSync, SEH, IOCP, dan kompatibilitas.

mod common;
mod compat_ansi;
pub mod compat;
mod dispatch;
pub mod ext_a;
mod ext_env;
mod ext_mapping;
mod ext_path;
mod ext_process;
mod ext_time;
mod ext_types;
mod file_ops;
pub mod iocp;
mod locale_misc;
mod memory;
mod module_fls;
mod process_thread;
mod seh;
mod seh_hw;
pub mod stubs;
mod sync;
mod sys_misc;
mod threadpool;
mod time_file;
mod timer_wait;
#[cfg(test)]
pub(crate) mod tests;

pub use crate::win32::handles::{BUILTIN_KERNEL32_HANDLE, BUILTIN_MSVCRT_HANDLE};
pub use crate::runtime::state::{ActiveRuntimeGuard, set_last_error_code, trace_named_call};
pub(crate) use crate::runtime::state::{
    install_loader_trace_mode, install_trace_filter, set_current_last_error, with_active_runtime,
};

pub(crate) use common::*;
pub use common::common_trap_stub_address;
pub use dispatch::{handler_address, resolve_kernel32_symbol};
pub(crate) use ext_env::*;
pub(crate) use ext_mapping::*;
pub(crate) use ext_path::*;
pub(crate) use ext_process::*;
pub(crate) use ext_time::*;
pub(crate) use ext_types::*;
pub use ext_env::set_env_value;
pub use ext_types::{k32_decode_pointer, k32_encode_pointer};
pub(crate) use file_ops::*;
pub use iocp::IocpTable;
pub(crate) use iocp::*;
pub(crate) use locale_misc::*;
pub(crate) use memory::*;
pub use memory::{win64_heap_alloc, win64_heap_free};
pub(crate) use module_fls::*;
pub(crate) use process_thread::*;
pub use process_thread::finalize_thread_exit_without_os_exit;
pub(crate) use seh::*;
pub(crate) use seh_hw::*;
pub(crate) use sync::*;
pub use sync::{
    close_win32_event_handle, dup_win32_event_handle, signal_win32_event,
    win64_wait_for_single_object,
};
pub(crate) use sys_misc::*;
pub(crate) use threadpool::*;
pub(crate) use time_file::*;
pub use time_file::{mark_kuser_shared_data_mapped, refresh_kuser_shared_data};
pub(crate) use timer_wait::*;
