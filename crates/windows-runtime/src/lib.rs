// Copyright (c) budicuy by dolphin developer 2026
//! Tipe inti Windows runtime, konversi Unicode stack-first, trait NTSync, dan tabel handle.

#![no_std]

pub mod compat_config;
pub mod crt_helpers;
pub mod diagnostics;
pub mod handle_table;
pub mod module_table;
pub mod nt_types;
pub mod ntsync;
pub mod path;
pub mod symbol_registry;
pub mod trace_filter;
pub mod unicode;
pub mod unwind;
pub mod virtual_memory;
pub mod wave3a_symbols;
pub mod window_types;

pub use compat_config::{CompatConfigError, CompatOptions, PrefixMode, parse_drive_spec};

pub use crt_helpers::{
    WCTYPE_ALPHA, WCTYPE_BLANK, WCTYPE_CONTROL, WCTYPE_DIGIT, WCTYPE_HEX, WCTYPE_LOWER,
    WCTYPE_PUNCT, WCTYPE_SPACE, WCTYPE_UPPER, ascii_to_lower_u16, ascii_to_upper_u16,
    is_wctype_match, ldexp_f64, parse_u64_base,
};
pub use diagnostics::{format_inspect_report, format_missing_symbol, format_symbol_call};
pub use handle_table::{ConsoleStreamKind, HandleEntry, HandleTable};
pub use module_table::{
    BuiltinModuleEntry, BuiltinModuleRegistry, BuiltinPriority, BuiltinSymbolResolver,
    ModuleEntry, ModuleInitState, ModuleOrigin, ModuleTable, extract_module_basename,
    normalize_ascii_lower,
};
pub use nt_types::{
    FileAccessMode, FileCreationDisposition, FileDescriptorRaw, FileMappingId, FindSearchId,
    Handle, INFINITE, MAX_STATIC_TLS_SLOTS, MemoryProtection, MemoryState, ModuleHandle, NtStatus,
    ProcessId, ProcessObjectId, ThreadId, ThreadObjectId, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT, WaitMode, Win32Error,
};
pub use ntsync::{
    EventResetMode, EventSignalState, InitialEventState, NtSyncBackend, NtSyncError,
    NtSyncObjectId, NtSyncWaitMultipleOutcome, NtSyncWaitOutcome,
};
pub use path::{
    DriveLetter, DriveMap, DriveMapping, PathError, RelativePathSegments, ResolvedWindowsPath,
    host_path_to_windows_path, resolve_windows_path_with_drives, translate_windows_path,
};
pub use symbol_registry::{
    AuditedSymbol, ImportAuditReport, OrdinalSymbolEntry, SymbolEntry, SymbolId, SymbolRegistry,
    SymbolStatus, WAVE_ONE_A_SYMBOLS, WAVE_ONE_B_SYMBOLS, WAVE_ONE_C_SYMBOLS,
    WAVE_THREE_A_SYMBOLS, WAVE_TWO_A_SYMBOLS, WAVE_TWO_B_SYMBOLS,
};
pub use trace_filter::TraceFilter;
pub use unicode::{utf8_to_utf16le, utf16le_to_utf8};
pub use unwind::{
    CONTEXT_FULL, MAX_UNWIND_CHAIN_DEPTH, UNW_FLAG_CHAININFO, UnwindCode, UnwindError,
    UnwindInfoHeader, UnwindOp, X64Context, parse_unwind_header, unwind_frame,
    unwind_frame_at_offset,
};
pub use virtual_memory::{
    MEM_PRIVATE, MemoryBasicInformation, RegionEntry, VIRTUAL_PAGE_SIZE, VirtualMemoryError,
    VirtualMemoryTracker,
};
pub use window_types::{
    GWL_EXSTYLE, GWL_STYLE, GWLP_HINSTANCE, GWLP_ID, GWLP_USERDATA, GWLP_WNDPROC, RectLayout,
    WS_BORDER, WS_CAPTION, WS_DLGFRAME, WS_POPUP, WS_THICKFRAME, WindowClassRecord, WindowHandle,
    WindowRecord, WindowRegistry,
};
