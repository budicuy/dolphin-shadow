// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem `kernel32.dll`: memori, file, proses/thread, sinkronisasi NTSync, SEH, IOCP, dan kompatibilitas.

mod common;
mod compat_ansi;
pub(crate) mod compat_ext;
pub mod compat;
mod dispatch;
pub mod ext_a;
mod ext_env;
mod ext_mapping;
mod ext_path;
mod ext_path_misc;
mod ext_process;
mod ext_time;
mod ext_types;
mod file_ops;
pub mod iocp;
mod locale_misc;
mod memory;
mod module_fls;
mod process_thread;
mod resources;
pub(crate) mod seh;
mod seh_hw;
pub mod stubs;
mod stubs_actctx;
pub(crate) mod sync;
mod sync_locks;
mod sys_misc;
mod threadpool;
mod time_file;
mod timer_wait;
#[cfg(test)]
pub(crate) mod tests;

pub use crate::win32::handles::{BUILTIN_KERNEL32_HANDLE, BUILTIN_MSVCRT_HANDLE};
pub use crate::debug::trace::trace_named_call;
pub use crate::runtime::state::{ActiveRuntimeGuard, set_last_error_code};
pub(crate) use crate::debug::trace::{install_loader_trace_mode, install_trace_filter};
pub(crate) use crate::runtime::state::{set_current_last_error, with_active_runtime};

pub(crate) use common::*;
pub(crate) use compat_ansi::k32_lc_map_string_a;
pub(crate) use common::{MEM_COMMIT, MEM_DECOMMIT, MEM_RELEASE, MEM_RESERVE, win32_protect_to_linux};
pub use common::common_trap_stub_address;
pub use dispatch::{handler_address, resolve_kernel32_symbol};
pub(crate) use ext_env::*;
pub(crate) use ext_mapping::*;
pub use ext_mapping::{k32_create_file_mapping_w, k32_map_view_of_file, k32_unmap_view_of_file};
pub(crate) use ext_path::*;
pub(crate) use ext_path_misc::*;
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
pub(crate) use memory::virtual_free_inner;
pub use memory::{win64_heap_alloc, win64_heap_free, win64_heap_realloc, win64_heap_size};
pub(crate) use module_fls::*;
pub use module_fls::{win64_get_module_handle_a, win64_get_proc_address};
pub(crate) use process_thread::*;
pub use process_thread::finalize_thread_exit_without_os_exit;
pub(crate) use resources::*;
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
