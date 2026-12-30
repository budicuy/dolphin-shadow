// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem thread Windows x64: layout TEB/PEB, `ThreadContext`, `ThreadManager`, bootstrap `clone`, dan suspend sinyal.

mod bootstrap;
mod context;
mod manager;
mod process_peb;
pub mod suspend;
mod teb_peb;
#[cfg(test)]
mod tests_context;
#[cfg(test)]
mod tests_manager;
#[cfg(test)]
mod tests_suspend;
mod tls_fls;

pub use bootstrap::{
    BootstrapExit, destroy_unused_child_bootstrap, prepare_child_bootstrap,
    run_child_bootstrap_and_return, spawn_guest_thread,
};
pub use context::ThreadContext;
pub use manager::{
    GuestThreadStart, RAW_CLONE_SPAWNER, RawCloneSpawner, STILL_ACTIVE, SpawnedThreadHandle,
    ThreadCallbackProvider, ThreadControlBlock, ThreadExitHook, ThreadJoinFn,
    ThreadLaunchRequest, ThreadManager, ThreadSpawner,
};
pub use process_peb::{
    ActiveProcessPebGuard, ProcessPeb, active_peb_addr, active_peb_image_path_utf16,
    update_active_current_directory,
};
pub use suspend::install_suspend_signal_handler;
pub use teb_peb::{
    FlsCallbackFn, ListEntry64, PebLdrData, ProcessEnvironmentBlock, RtlUserProcessParameters,
    RtlUserProcessParametersFull, ThreadEnvironmentBlock,
};
