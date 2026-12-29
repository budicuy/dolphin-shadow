// Copyright (c) budicuy by dolphin developer 2026
//! Tipe inti Windows runtime, konversi Unicode stack-first, trait NTSync, dan tabel handle.

#![no_std]

pub mod cert_pem;
pub mod compat_config;
pub mod crt_helpers;
pub mod crypto_types;
pub mod cursor_bitmap;
pub mod device_namespace;
pub mod diagnostics;
pub mod handle_table;
pub mod hid_gamepad;
pub mod input_fabric;
pub mod iocp_types;
pub mod module_table;
pub mod net_types;
pub mod nt_types;
pub mod ntsync;
pub mod path;
pub mod service_table;
pub mod symbol_registry;
pub mod trace_filter;
pub mod unicode;
pub mod unwind;
pub mod virtual_memory;
pub mod wave3a_symbols;
pub mod wave3b_symbols;
pub mod wave3c_symbols;
pub mod wave4a_symbols;
pub mod wave4c_symbols;
pub mod wave5a_symbols;
pub mod wave5b_symbols;
pub mod window_types;
pub mod xinput_types;

pub use cert_pem::{PemError, parse_pem_certificates};
pub use compat_config::{
    CompatConfigError, CompatOptions, DriverMode, PrefixMode, parse_drive_spec, parse_driver_mode,
};
pub use device_namespace::{DeviceId, DeviceNamespace, DeviceRecordView, parse_device_path};
pub use crypto_types::{
    BCRYPT_ALG_HANDLE_HMAC_FLAG, BCRYPT_ALG_HANDLE_TAG, BCRYPT_BLOCK_PADDING,
    BCRYPT_HASH_HANDLE_TAG, BCRYPT_KEY_HANDLE_TAG, BCryptAlgHandle,
    BCryptAuthCipherModeInfoLayout, BCryptHashHandle, BCryptKeyHandle, CipherChainingMode,
    CryptoAlgorithm, parse_bcrypt_algorithm, parse_bcrypt_chaining_mode,
};
pub use cursor_bitmap::{
    BitmapInfoHeaderLayout, BitmapObjectLayout, ConvertedCursor, IconInfoLayout, MAX_CURSOR_DIM,
    RawBitmapView, WL_SHM_FORMAT_ARGB8888, compute_cursor_logical_size, convert_icon_to_argb8888,
    fnv1a_cursor_hash, premultiply_bgra_to_argb8888,
};
pub use iocp_types::{CompletionPacket, CompletionQueue, IocpId};
pub use service_table::{
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STOP,
    SERVICE_KERNEL_DRIVER, SERVICE_NO_CHANGE, SERVICE_RUNNING_VALUE, SERVICE_START_PENDING_VALUE,
    SERVICE_STOP_PENDING_VALUE, SERVICE_STOPPED_VALUE, SERVICE_WIN32_OWN_PROCESS, ServiceError,
    ServiceHandle, ServiceManagerHandle, ServiceRecordView, ServiceState, ServiceStatusLayout,
    ServiceStatusProcessLayout, ServiceTable,
};
pub use net_types::{
    FirstRequestGate, IpKind, SOCKET_ERROR, SocketProtocol, WSAECONNREFUSED, WSAEINVAL,
    WSAENOTSOCK, WSAEWOULDBLOCK, classify_sockaddr_ipv4, classify_sockaddr_ipv6,
};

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
    Handle, INFINITE, JobObjectId, MAX_STATIC_TLS_SLOTS, MemoryProtection, MemoryState,
    ModuleHandle, NamedPipeId, NtStatus, ProcessId, ProcessObjectId, ThreadId, ThreadObjectId,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WaitMode, Win32Error,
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
    SymbolStatus, WAVE_FIVE_A_SYMBOLS, WAVE_FIVE_B_ALL_ORDINALS, WAVE_FIVE_B_SYMBOLS,
    WAVE_FOUR_A_SYMBOLS, WAVE_FOUR_C_ALL_ORDINALS, WAVE_FOUR_C_SYMBOLS, WAVE_ONE_A_SYMBOLS,
    WAVE_ONE_B_SYMBOLS, WAVE_ONE_C_SYMBOLS, WAVE_THREE_A_SYMBOLS, WAVE_THREE_C_SYMBOLS,
    WAVE_TWO_A_SYMBOLS, WAVE_TWO_B_SYMBOLS,
};
pub use trace_filter::{LoaderTraceMode, TraceFilter};
pub use unicode::{utf8_to_utf16le, utf16le_to_utf8};
pub use unwind::{
    CONTEXT_FULL, DispatcherContext, MAX_UNWIND_CHAIN_DEPTH, UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UnwindCode, UnwindError, UnwindHandlerInfo,
    UnwindHandlerKind, UnwindInfoHeader, UnwindOp, X64Context, parse_unwind_handler,
    parse_unwind_header, unwind_frame, unwind_frame_at_offset,
};
pub use virtual_memory::{
    MEM_PRIVATE, MemoryBasicInformation, RegionEntry, VIRTUAL_PAGE_SIZE, VirtualMemoryError,
    VirtualMemoryTracker,
};
pub use input_fabric::{
    FractionalAccumulator, PointerConstraintMode, PointerLockReason, PointerModeMachine,
    RawInputRegFlags, ScrollAxisInput, resolve_scroll_delta_120,
};
pub use window_types::{
    GWL_EXSTYLE, GWL_STYLE, GWLP_HINSTANCE, GWLP_ID, GWLP_USERDATA, GWLP_WNDPROC, KeyStateTable,
    MOUSE_MOVE_RELATIVE, MessageQueue, MsgLayout, PM_NOREMOVE, PM_REMOVE, PointLayout,
    RIM_TYPEHID, RIM_TYPEKEYBOARD, RIM_TYPEMOUSE, RawMouseEvent, RawMouseQueue, RectLayout,
    WM_CHAR, WM_CLOSE, WM_DESTROY, WM_INPUT, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NULL, WM_QUIT, WM_RBUTTONDOWN, WM_RBUTTONUP,
    WS_BORDER, WS_CAPTION, WS_DLGFRAME, WS_POPUP, WS_THICKFRAME, WindowClassRecord, WindowHandle,
    WindowRecord, WindowRegistry,
};
pub use xinput_types::{
    AxisPolarity, BATTERY_LEVEL_FULL, BATTERY_TYPE_WIRED, ERROR_DEVICE_NOT_CONNECTED, ERROR_EMPTY,
    ERROR_SUCCESS, EvdevAxisRange, GamepadButtonState, GuideButtonMask, XINPUT_DEVSUBTYPE_GAMEPAD,
    XINPUT_DEVTYPE_GAMEPAD, XINPUT_GAMEPAD_A, XINPUT_GAMEPAD_B, XINPUT_GAMEPAD_BACK,
    XINPUT_GAMEPAD_DPAD_DOWN, XINPUT_GAMEPAD_DPAD_LEFT, XINPUT_GAMEPAD_DPAD_RIGHT,
    XINPUT_GAMEPAD_DPAD_UP, XINPUT_GAMEPAD_GUIDE, XINPUT_GAMEPAD_LEFT_SHOULDER,
    XINPUT_GAMEPAD_LEFT_THUMB, XINPUT_GAMEPAD_RIGHT_SHOULDER, XINPUT_GAMEPAD_RIGHT_THUMB,
    XINPUT_GAMEPAD_START, XINPUT_GAMEPAD_X, XINPUT_GAMEPAD_Y, XINPUT_MAX_USERS,
    XInputBatteryInfoLayout, XInputCapabilitiesLayout, XInputGamepadLayout, XInputStateLayout,
    XInputVibrationLayout, normalize_axis_i16, normalize_trigger_u8,
};
