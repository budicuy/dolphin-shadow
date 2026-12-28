// Copyright (c) budicuy by dolphin developer 2026
//! Tipe inti Windows runtime, konversi Unicode stack-first, trait NTSync, dan tabel handle.

#![no_std]

pub mod diagnostics;
pub mod handle_table;
pub mod module_table;
pub mod nt_types;
pub mod ntsync;
pub mod path;
pub mod symbol_registry;
pub mod unicode;
pub mod unwind;
pub mod virtual_memory;

pub use diagnostics::{format_inspect_report, format_missing_symbol, format_symbol_call};
pub use handle_table::{ConsoleStreamKind, HandleEntry, HandleTable};
pub use module_table::{
    BuiltinModuleEntry, BuiltinModuleRegistry, BuiltinSymbolResolver, ModuleEntry,
    ModuleInitState, ModuleOrigin, ModuleTable, normalize_ascii_lower,
};
pub use nt_types::{
    FileAccessMode, FileCreationDisposition, FileDescriptorRaw, Handle, INFINITE,
    MAX_STATIC_TLS_SLOTS, MemoryProtection, MemoryState, ModuleHandle, NtStatus, ProcessId,
    ThreadId, ThreadObjectId, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WaitMode, Win32Error,
};
pub use ntsync::{
    EventResetMode, EventSignalState, InitialEventState, NtSyncBackend, NtSyncError,
    NtSyncObjectId, NtSyncWaitMultipleOutcome, NtSyncWaitOutcome,
};
pub use path::{PathError, RelativePathSegments, translate_windows_path};
pub use symbol_registry::{
    AuditedSymbol, ImportAuditReport, SymbolEntry, SymbolId, SymbolRegistry, SymbolStatus,
    WAVE_ONE_A_SYMBOLS, WAVE_ONE_B_SYMBOLS, WAVE_ONE_C_SYMBOLS,
};
pub use unicode::{utf8_to_utf16le, utf16le_to_utf8};
pub use unwind::{
    MAX_UNWIND_CHAIN_DEPTH, UNW_FLAG_CHAININFO, UnwindCode, UnwindError, UnwindInfoHeader,
    UnwindOp, X64ContextSubset, parse_unwind_header, unwind_frame, unwind_frame_at_offset,
};
pub use virtual_memory::{
    MEM_PRIVATE, MemoryBasicInformation, RegionEntry, VIRTUAL_PAGE_SIZE, VirtualMemoryError,
    VirtualMemoryTracker,
};
