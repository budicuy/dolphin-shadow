// Copyright (c) budicuy by dolphin developer 2026
//! Tipe inti Windows runtime, konversi Unicode stack-first, trait NTSync, dan tabel handle.

#![no_std]

pub mod handle_table;
pub mod nt_types;
pub mod ntsync;
pub mod unicode;

pub use handle_table::{ConsoleStreamKind, HandleEntry, HandleTable};
pub use nt_types::{
    Handle, INFINITE, NtStatus, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, Win32Error,
};
pub use ntsync::{
    EventResetMode, EventSignalState, InitialEventState, NtSyncBackend, NtSyncError,
    NtSyncObjectId, NtSyncWaitOutcome,
};
pub use unicode::{utf8_to_utf16le, utf16le_to_utf8};
