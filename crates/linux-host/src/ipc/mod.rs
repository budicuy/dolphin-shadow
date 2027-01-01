// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem IPC lintas-proses: namespace socket, pewarisan handle `SCM_RIGHTS`, dan Named Pipe `AF_UNIX`.

pub mod driver_ipc;
pub mod handle_passing;
pub mod named_pipe;
pub mod namespace;
pub mod process_registry;
pub mod shared_sync;
