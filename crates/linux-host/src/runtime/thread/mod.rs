// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem thread Windows x64: layout TEB/PEB, `ThreadContext`, `ThreadManager`, bootstrap `clone`, dan suspend sinyal.

mod bootstrap;
mod context;
mod ldr_list;
mod manager;
mod process_peb;
pub mod suspend;
pub(crate) mod teb_peb;
#[cfg(test)]
mod tests_context;
#[cfg(test)]
mod tests_manager;
#[cfg(test)]
mod tests_suspend;
mod tls_fls;
mod worker;

pub use bootstrap::{
    BootstrapExit, destroy_unused_child_bootstrap, prepare_child_bootstrap,
    run_child_bootstrap_and_return, spawn_guest_thread,
};
pub use context::ThreadContext;
pub(crate) use worker::{spawn_typed_worker, spawn_typed_worker_detached};
pub(crate) use teb_peb::read_fs_gs_bases_cached;
pub use ldr_list::{LdrDataTableEntry64, LdrListManager};
pub use manager::{
    GuestThreadStart, RAW_CLONE_SPAWNER, RawCloneSpawner, STILL_ACTIVE, SpawnedThreadHandle,
    ThreadCallbackProvider, ThreadControlBlock, ThreadExitHook, ThreadJoinFn,
    ThreadLaunchRequest, ThreadManager, ThreadSpawner,
};
pub use process_peb::{
    ActiveProcessPebGuard, ProcessPeb, active_peb_addr, active_peb_append_ldr_module,
    active_peb_enum_ldr_module_bases, active_peb_image_path_utf16, active_peb_prepend_ldr_module,
    active_peb_unlink_ldr_module, update_active_current_directory,
};
pub use suspend::install_suspend_signal_handler;
pub use teb_peb::{
    FlsCallbackFn, ListEntry64, PebLdrData, ProcessEnvironmentBlock, RtlUserProcessParameters,
    RtlUserProcessParametersFull, ThreadEnvironmentBlock,
};
